use crate::connection::{Connection, EstablishedConnection};
use kvarn::prelude::{internals::*, *};
use std::net::{Ipv4Addr, SocketAddrV4};

#[path = "url-rewrite.rs"]
pub mod url_rewrite;

pub use async_bits::CopyBuffer;

#[macro_use]
pub mod async_bits {
    use kvarn::prelude::*;
    macro_rules! ready {
        ($poll: expr) => {
            match $poll {
                Poll::Ready(v) => v,
                Poll::Pending => return Poll::Pending,
            }
        };
    }

    #[derive(Debug)]
    pub struct CopyBuffer {
        read_done: bool,
        pos: usize,
        cap: usize,
        buf: Box<[u8]>,
    }

    impl CopyBuffer {
        pub fn new() -> Self {
            Self {
                read_done: false,
                pos: 0,
                cap: 0,
                buf: vec![0; 2048].into_boxed_slice(),
            }
        }
        pub fn with_capacity(initialized: usize) -> Self {
            Self {
                read_done: false,
                pos: 0,
                cap: 0,
                buf: vec![0; initialized].into_boxed_slice(),
            }
        }

        /// Returns Ok(true) if it's done reading.
        pub fn poll_copy<R, W>(
            &mut self,
            cx: &mut Context<'_>,
            mut reader: Pin<&mut R>,
            mut writer: Pin<&mut W>,
        ) -> Poll<io::Result<bool>>
        where
            R: AsyncRead + ?Sized,
            W: AsyncWrite + ?Sized,
        {
            loop {
                // If our buffer is empty, then we need to read some data to
                // continue.
                if self.pos == self.cap && !self.read_done {
                    let me = &mut *self;
                    let mut buf = ReadBuf::new(&mut me.buf);
                    ready!(reader.as_mut().poll_read(cx, &mut buf))?;
                    let n = buf.filled().len();
                    if n == 0 {
                        self.read_done = true;
                    } else {
                        self.pos = 0;
                        self.cap = n;
                    }
                }

                // If our buffer has some data, let's write it out!
                while self.pos < self.cap {
                    let i = ready!(
                        writer
                            .as_mut()
                            .poll_write(cx, &self.buf[self.pos..self.cap])
                    )?;
                    if i == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into writer",
                        )));
                    } else {
                        self.pos += i;
                    }
                    if self.pos >= self.cap {
                        return Poll::Ready(Ok(false));
                    }
                }

                // If we've written all the data and we've seen EOF, flush out the
                // data and finish the transfer.
                if self.pos == self.cap && self.read_done {
                    ready!(writer.as_mut().poll_flush(cx))?;
                    return Poll::Ready(Ok(true));
                }
            }
        }
    }
    impl Default for CopyBuffer {
        fn default() -> Self {
            Self::new()
        }
    }
}

#[doc(hidden)]
pub mod chain {
    use super::*;

    pub struct Chain<T, U> {
        first: T,
        second: U,
        done_first: bool,
    }

    pub(super) fn chain<T, U>(first: T, second: U) -> Chain<T, U>
    where
        T: AsyncRead,
        U: AsyncRead,
    {
        Chain {
            first,
            second,
            done_first: false,
        }
    }

    impl<T, U> fmt::Debug for Chain<T, U>
    where
        T: fmt::Debug,
        U: fmt::Debug,
    {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Chain")
                .field("t", &self.first)
                .field("u", &self.second)
                .finish()
        }
    }

    impl<T, U> AsyncRead for Chain<T, U>
    where
        T: AsyncRead + Unpin,
        U: AsyncRead + Unpin,
    {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let me = &mut *self;

            if !me.done_first {
                let rem = buf.remaining();
                ready!(Pin::new(&mut me.first).poll_read(cx, buf))?;
                if buf.remaining() == rem {
                    me.done_first = true;
                } else {
                    return Poll::Ready(Ok(()));
                }
            }
            Pin::new(&mut me.second).poll_read(cx, buf)
        }
    }
}

pub enum MaybeChunked<R1, R2> {
    No(R1),
    Yes(async_chunked_transfer::Decoder<R2>),
}
impl<R1: AsyncRead + Unpin, R2: AsyncRead + Unpin> AsyncRead for MaybeChunked<R1, R2> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::No(reader) => Pin::new(reader).poll_read(cx, buf),
            Self::Yes(reader) => Pin::new(reader).poll_read(cx, buf),
        }
    }
}

pub enum ConnectionResponse {
    Whole(Response<Bytes>),
    /// First part of body is in [`Response::body`], the remaining, `len - response.body().len()`
    /// bytes, are readable from the [`EstablishedConnection`]. If the transfer-encoding is
    /// chunked, the [`Response::body`] is also chunked so you can just continue relaying the data.
    Partial {
        len: Option<u64>,
        response: Response<Bytes>,
    },
}
const REQUEST_BODY_BUFFER_SIZE: usize = 1024 * 1024;

async fn read_request_prefix(body: &mut Body) -> io::Result<(Bytes, Bytes)> {
    let mut prefix = BytesMut::with_capacity(REQUEST_BODY_BUFFER_SIZE);
    let mut overflow = Bytes::new();

    while prefix.len() < REQUEST_BODY_BUFFER_SIZE {
        let Some(chunk) = body.read_chunk().await? else {
            break;
        };
        let copy_len = (REQUEST_BODY_BUFFER_SIZE - prefix.len()).min(chunk.len());
        prefix.extend_from_slice(&chunk[..copy_len]);
        if copy_len < chunk.len() {
            overflow = chunk.slice(copy_len..);
            break;
        }
    }

    Ok((prefix.freeze(), overflow))
}

impl EstablishedConnection {
    /// If the response body is `max_len` or greater, it is streamed. See
    /// [`ConnectionResponse::Partial`].
    pub async fn request<T: Debug>(
        &mut self,
        request: &Request<T>,
        body_prefix: &[u8],
        body_overflow: Bytes,
        body_stream: &mut Body,
        timeout: Duration,
        max_len_without_stream_body: usize,
    ) -> Result<ConnectionResponse, GatewayError> {
        let mut buffered = tokio::io::BufWriter::new(&mut *self);
        debug!("Sending request");
        trace!("data: {:?}", Bytes::copy_from_slice(body_prefix));
        write::request_head(request, &mut buffered).await?;
        buffered.write_all(body_prefix).await?;
        if !body_overflow.is_empty() {
            buffered.write_all(&body_overflow).await?;
        }
        while let Some(chunk) = body_stream.read_chunk().await? {
            buffered.write_all(&chunk).await?;
        }
        buffered.flush().await?;

        debug!("Sent reverse-proxy request. Reading response.");

        let response = match tokio::time::timeout(
            timeout,
            kvarn::prelude::async_bits::read::response(&mut *self, 4 * 1024 * 1024, timeout),
        )
        .await
        {
            Ok(result) => match result {
                Err(err) => return Err(err.into()),
                Ok(response) => {
                    debug!(
                        "Got initial response: {} len: {}.",
                        response.status(),
                        response.body().len()
                    );
                    trace!("{:#?}", response.headers());
                    let chunked =
                        utils::header_eq(response.headers(), "transfer-encoding", "chunked");

                    if chunked {
                        return Ok(ConnectionResponse::Partial {
                            len: None,
                            response,
                        });
                    }

                    let len = if chunked {
                        u64::MAX
                    } else if body_prefix.is_empty() && body_overflow.is_empty() {
                        utils::get_body_length_response(&response, Some(request.method()))
                    } else {
                        utils::get_body_length_response(&response, None)
                    };

                    if !chunked && len > max_len_without_stream_body as u64 {
                        return Ok(ConnectionResponse::Partial {
                            len: Some(len),
                            // it isn't chunked, so this is fine!
                            response,
                        });
                    }

                    let (head, body) = utils::split_response(response);

                    let body = if len == 0 || len <= body.len() as u64 {
                        body
                    } else {
                        // only when we are not streaming & not chunked
                        // LET ME BE CLEAR: chunked can not happen here
                        let mut buffer = BytesMut::with_capacity(body.len() + 512);
                        let original_body_len = body.len();

                        buffer.extend(&body);

                        if let Ok(result) = tokio::time::timeout(
                            timeout,
                            read_to_end_or_max(
                                &mut buffer,
                                self,
                                len.min(max_len_without_stream_body as u64) as usize,
                            ),
                        )
                        .await
                        {
                            result?;
                        } else {
                            warn!("Remote read timed out.");
                            unsafe { buffer.set_len(original_body_len) };
                        }

                        buffer.freeze()
                    };

                    head.map(|()| body)
                }
            },
            Err(_) => return Err(GatewayError::Timeout),
        };
        Ok(ConnectionResponse::Whole(response))
    }
}

#[derive(Debug)]
pub enum GatewayError {
    Io(io::Error),
    Timeout,
    Parse(parse::Error),
}
impl From<io::Error> for GatewayError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
impl From<parse::Error> for GatewayError {
    fn from(err: parse::Error) -> Self {
        Self::Parse(err)
    }
}

#[derive(Debug)]
pub enum OpenBackError {
    Front(io::Error),
    Back(io::Error),
    Closed,
}
impl OpenBackError {
    pub fn get_io(&self) -> Option<&io::Error> {
        match self {
            Self::Front(e) | Self::Back(e) => Some(e),
            Self::Closed => None,
        }
    }
    pub fn get_io_kind(&self) -> io::ErrorKind {
        match self {
            Self::Front(e) | Self::Back(e) => e.kind(),
            Self::Closed => io::ErrorKind::BrokenPipe,
        }
    }
}
pub struct ByteProxy<'a, B: AsyncRead + AsyncWrite + Unpin> {
    front: &'a mut ResponseBodyPipe,
    back: &'a mut B,
    front_buf: Vec<u8>,
    back_buf: Vec<u8>,
}
impl<'a, B: AsyncRead + AsyncWrite + Unpin> ByteProxy<'a, B> {
    pub fn new(front: &'a mut ResponseBodyPipe, back: &'a mut B) -> Self {
        Self {
            front,
            back,
            front_buf: Vec::with_capacity(16 * 1024),
            back_buf: Vec::with_capacity(16 * 1024),
        }
    }
    pub async fn channel(&mut self) -> Result<(), OpenBackError> {
        let mut front_done = false;
        let mut back_done = false;
        loop {
            match (front_done, back_done) {
                // if any one is done, close the other!
                (true, false) => {
                    self.back.shutdown().await.map_err(OpenBackError::Back)?;
                    break;
                }
                (false, true) => {
                    if let ResponseBodyPipe::Http1(h1) = self.front {
                        h1.lock()
                            .await
                            .shutdown()
                            .await
                            .map_err(OpenBackError::Front)?;
                        break;
                    } else {
                        front_done = true;
                    }
                }
                (false, false) => {
                    let ResponseBodyPipe::Http1(h1) = self.front else {
                        // won't ever go into this branch again
                        front_done = true;
                        continue;
                    };
                    let front_read = async {
                        unsafe { self.front_buf.set_len(self.front_buf.capacity()) };
                        let read = h1
                            .lock()
                            .await
                            .read(&mut self.front_buf)
                            .await
                            .map_err(OpenBackError::Front)?;
                        if read == 0 {
                            front_done = true;
                        }
                        unsafe { self.front_buf.set_len(read) };
                        Ok::<(), OpenBackError>(())
                    };

                    let back_read = async {
                        unsafe { self.back_buf.set_len(self.back_buf.capacity()) };
                        let read = self
                            .back
                            .read(&mut self.back_buf)
                            .await
                            .map_err(OpenBackError::Back)?;
                        if read == 0 {
                            back_done = true;
                        }
                        unsafe { self.back_buf.set_len(read) };
                        Ok::<(), OpenBackError>(())
                    };
                    tokio::select! {
                        r = front_read => {
                            r?;
                            self.back
                                .write_all(&self.front_buf)
                                .await
                                .map_err(OpenBackError::Back)?;
                            self.back
                                .flush()
                                .await
                                .map_err(OpenBackError::Back)?;
                        }
                        r = back_read => {
                            r?;
                            self.front
                                .send(Bytes::copy_from_slice(&self.back_buf))
                                .await
                                .map_err(io::Error::from)
                                .map_err(OpenBackError::Front)?;
                            self.front
                                .flush()
                                .await
                                .map_err(io::Error::from)
                                .map_err(OpenBackError::Front)?;
                        }
                    }
                }
                (true, true) => {
                    break;
                }
            }
        }
        Ok(())
    }
}

/// Modifies the outgoing request and its buffered body prefix. Any streamed remainder is unchanged.
pub type ModifyRequestFn = Arc<dyn Fn(&mut Request<()>, &mut Bytes, SocketAddr) + Send + Sync>;
/// Selects the upstream using the request and up to the first 1 MiB of its body.
pub type GetConnectionFn = Arc<dyn (Fn(&FatRequest, &Bytes) -> Option<Connection>) + Send + Sync>;

/// Creates a new [`GetConnectionFn`] which always returns `kind`
pub fn static_connection(kind: Connection) -> GetConnectionFn {
    Arc::new(move |_, _| Some(kind.clone()))
}

#[must_use = "mount the reverse proxy manager"]
pub struct Manager {
    when: extensions::If,
    connection: GetConnectionFn,
    modify: Vec<ModifyRequestFn>,
    timeout: Duration,
    rewrite_url: bool,
    priority: i32,
}
impl Manager {
    /// Consider using [`static_connection`] if your connection type is not dependent of the request.
    pub fn new(when: extensions::If, connection: GetConnectionFn, timeout: Duration) -> Self {
        Self {
            when,
            connection,
            modify: vec![],
            timeout,
            rewrite_url: true,
            priority: -128,
        }
    }
    /// Disables the built-in feature of rewriting the relative URLs so they point to the forwarded
    /// site.
    ///
    /// **NOTE** that rewrite doesn't work when the response body is streamed.
    pub fn disable_url_rewrite(mut self) -> Self {
        self.rewrite_url = false;
        self
    }
    /// Set the priority of the extension. The default is `-128`.
    pub fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }
    /// Add a function to run before the request is sent.
    /// These are ran in the order they are added in.
    pub fn add_modify_fn(mut self, modify: ModifyRequestFn) -> Self {
        self.modify.push(modify);
        self
    }
    /// [Add a modify fn](Self::add_modify_fn) which adds the IP of the request as the header
    /// `x-real-ip`.
    pub fn with_x_real_ip(self) -> Self {
        self.add_modify_fn(Arc::new(|req, _, addr| {
            req.headers_mut().insert(
                "x-real-ip",
                HeaderValue::try_from(addr.ip().to_string()).unwrap(),
            );
        }))
    }
    /// Consider using [`static_connection`] if your connection type is not dependent of the request.
    pub fn base(base_path: &str, connection: GetConnectionFn, timeout: Duration) -> Self {
        assert_eq!(base_path.chars().next(), Some('/'));
        let path = if base_path.ends_with('/') {
            base_path.to_owned()
        } else {
            let mut s = String::with_capacity(base_path.len() + 1);
            s.push_str(base_path);
            s.push('/');
            s
        };
        let path = Arc::new(path);

        let when_path = Arc::clone(&path);
        let when = Box::new(move |request: &FatRequest, _host: &Host| {
            request.uri().path().starts_with(when_path.as_str())
        });

        let modify: ModifyRequestFn = Arc::new(move |request, _, _| {
            let path = Arc::clone(&path);

            let mut parts = request.uri().clone().into_parts();

            if let Some(path_and_query) = parts.path_and_query.as_ref() {
                if let Some(s) = path_and_query.as_str().get(path.as_str().len() - 1..) {
                    // We know this is a good path and query; we've just removed the first x bytes.
                    // The -1 will always be on a char boundary; the last character is always '/'
                    let short =
                        uri::PathAndQuery::from_maybe_shared(Bytes::copy_from_slice(s.as_bytes()))
                            .unwrap();
                    parts.path_and_query = Some(short);
                    if parts.authority.is_some() {
                        parts.scheme = Some(uri::Scheme::HTTP);
                    }
                    // For unwrap, see ↑
                    let uri = Uri::from_parts(parts).unwrap();
                    *request.uri_mut() = uri;
                } else {
                    error!(
                        "We didn't get the expected path string from Kvarn. We asked for one which started with `base_path`"
                    );
                }
            }
        });

        Self::new(when, connection, timeout).add_modify_fn(modify)
    }
    /// Attach this reverse proxy to `extensions`.
    ///
    /// !!Please!! use a [`crate::force_cache`] extension on the paths where the reverse proxy
    /// acts, with [`comprash::ClientCachePreference::Ignore`].
    /// ALSO, disable server cache!
    pub fn mount(self, extensions: &mut Extensions) {
        let connection = self.connection;
        let modify = self.modify;

        macro_rules! return_status {
            ($result:expr, $status:expr, $host:expr) => {
                match $result {
                    Some(v) => v,
                    None => {
                        return default_error_response($status, $host, None).await;
                    }
                }
            };
        }

        let timeout = self.timeout;
        let rewrite_url = self.rewrite_url;

        // Strategy for sending body:
        //
        // # It fits in memory
        //
        // - content-length: Swell, nice, excellent.
        // - chunked encoding: we can't guarantee it fits in memory
        //
        // # Doesn't fit in memory
        //
        // - content-length: excellent, we start streaming, same for HTTP/1 & HTTP/2-3
        // - chunked encoding: fuck my life. HTTP/1: stream chunked encoding. HTTP/2-3:
        //   DON'T SEND "early body" (obtained when reading headers etc).
        //   decode (including "early body") and stream on the fly
        extensions.add_prepare_fn(
            self.when,
            prepare!(
                req,
                host,
                _path,
                addr,
                move |connection: GetConnectionFn,
                      modify: Vec<ModifyRequestFn>,
                      timeout: Duration,
                      rewrite_url: bool| {
                    let mut empty_req = utils::empty_clone_request(req);
                    let (mut bytes, body_overflow) = return_status!(
                        read_request_prefix(req.body_mut()).await.ok(),
                        StatusCode::BAD_GATEWAY,
                        host
                    );

                    let connection =
                        return_status!(connection(req, &bytes), StatusCode::BAD_REQUEST, host);
                    let mut connection = return_status!(
                        connection.establish().await.ok(),
                        StatusCode::GATEWAY_TIMEOUT,
                        host
                    );

                    empty_req
                        .headers_mut()
                        .insert("accept-encoding", HeaderValue::from_static("identity"));

                    // "pgrade" covers both upper and lower case "upgrade"
                    if !empty_req
                        .headers()
                        .get("connection")
                        .and_then(|h| h.to_str().ok())
                        .is_some_and(|h| h.contains("pgrade"))
                    {
                        empty_req
                            .headers_mut()
                            .insert("connection", HeaderValue::from_static("close"));
                    }

                    *empty_req.version_mut() = Version::HTTP_11;

                    if let Ok(value) = host.name.parse() {
                        empty_req.headers_mut().insert("host", value);
                    }

                    let wait = matches!(empty_req.method(), &Method::CONNECT)
                        || empty_req.headers().get("upgrade")
                            == Some(&HeaderValue::from_static("websocket"));

                    let path = empty_req.uri().path().to_owned();

                    for modify in modify {
                        modify(&mut empty_req, &mut bytes, addr);
                    }

                    debug!("Got request for {}", req.uri());
                    trace!("{req:#?}");

                    // limit cached responses to 10 MB, otherwise stream body
                    let max_len = 10 * 1024 * 1024;
                    let result = connection
                        .request(
                            &empty_req,
                            &bytes,
                            body_overflow,
                            req.body_mut(),
                            *timeout,
                            max_len,
                        )
                        .await;
                    let mut response = match result {
                        Ok(response) => {
                            let (mut response, others) = match response {
                                ConnectionResponse::Whole(r) => {
                                    debug!("Response {} with length {}", r.status(), r.body().len());
                                    let mut b = None;
                                    let r = r.map(|bod| {
                                        b = Some(bod);
                                    });
                                    trace!("{r:#?}");
                                    let r = r.map(|()|b.unwrap());
                                    (r, None)
                                },
                                ConnectionResponse::Partial { len, response } => {
                                    debug!("Partial response {} with length {} (maybe chunked)", response.status(), response.body().len());
                                    trace!("{response:#?}");
                                    (response, Some(len))
                                }
                            };

                            // if we plan to stream the body, don't rewrite parts of it.
                            if *rewrite_url && others.is_none() {
                                let content_type = response
                                    .headers()
                                    .get("content-type")
                                    .and_then(|ct| ct.to_str().ok())
                                    .and_then(|ct| ct.parse::<Mime>().ok());
                                if let Some(
                                    (mime::TEXT, mime::HTML | mime::CSS)
                                    | (mime::APPLICATION, mime::JAVASCRIPT),
                                ) = content_type.as_ref().map(|ct| (ct.type_(), ct.subtype()))
                                {
                                    if let Some(prefix) = path.strip_suffix(empty_req.uri().path())
                                    {
                                        // Since we strip `.path` (which starts with `/`, Kvarn denies requests with more than one `/`),
                                        // prefix is guaranteed not to end with `/`.
                                        response = response.map(|body| {
                                            url_rewrite::absolute(&body, prefix).freeze()
                                        });
                                    }
                                }
                            }
                            let headers = response.headers_mut();
                            if let None | Some(None) = &others {
                                utils::remove_all_headers(headers, "content-length");
                            }
                            utils::remove_all_headers(headers, "keep-alive");
                            if headers
                                .get("connection")
                                .and_then(|h| h.to_str().ok())
                                .map(|h| !h.trim().eq_ignore_ascii_case("upgrade"))
                                .unwrap_or(true)
                            {
                                utils::remove_all_headers(headers, "connection");
                            }

                            if let Some(len) = others {
                                debug!("len: {len:?}");
                                if let Some(len) = len {
                                    response.headers_mut().insert(
                                        "content-length",
                                        HeaderValue::from_bytes(len.to_string().as_bytes())
                                            .expect("integer isn't HeaderValue?"),
                                    );
                                }

                                let stream_decode_chunked =
                                    len.is_none()
                                    && !matches!(
                                        req.version(),
                                        Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11
                                    );

                                if stream_decode_chunked {
                                    utils::remove_all_headers(response.headers_mut(), "transfer-encoding");
                                    if response.headers().get("content-encoding").is_none() {
                                        response.headers_mut().insert("content-encoding", HeaderValue::from_static("identity"));
                                    }
                                }
                                let chunked_body = if stream_decode_chunked {
                                    let mut tmp = None;
                                    response = response.map(|b| {
                                        tmp = Some(b);
                                        Bytes::new()
                                    });
                                    Some(tmp.unwrap())
                                }else {
                                    None
                                };

                                if wait {
                                    error!(
                                        "Waiting for websocket but also \
                                        streaming body of length > {max_len}"
                                    );
                                }
                                debug!("Sent with body len {:?}. Chunked body: {:?}", response.body().len(), chunked_body.as_ref().map(|b|b.len()));
                                trace!("Final response {response:#?}");
                                // trust me bro, it's stringently read
                                #[allow(clippy::uninit_vec)]
                                return FatResponse::no_cache(response).with_future_and_maybe_len(
                                    (
                                    response_pipe_fut!(
                                        response_pipe,
                                        _,
                                        move |connection: EstablishedConnection,
                                              chunked_body: Option<Bytes>| {
                                            let mut reader = if let Some(chunked_body) = chunked_body {
                                                let reader = chain::chain(std::io::Cursor::new(chunked_body), connection);
                                                let buffered = tokio::io::BufReader::with_capacity(1024 * 1024, reader);
                                                let decoder = async_chunked_transfer::Decoder::new(buffered);
                                                MaybeChunked::Yes(decoder)
                                            }else {
                                                MaybeChunked::No(connection)
                                            };

                                            let mut buf = Vec::with_capacity(1024 * 1024);
                                            unsafe { buf.set_len(buf.capacity()) };
                                            let mut bytes_since_wait = 0;
                                            let mut pos = 0;
                                            loop {
                                                // add 1 at the top to skip waiting for connection on first iter
                                                trace!("Can read {}", buf.capacity() - pos);
                                                trace!("Yield");
                                                let r = reader.read(&mut buf[pos..]).await;
                                                // okey this is crazy deep nesting i'm sorry
                                                match r {
                                                    Ok(read) => {
                                                        trace!("Read {read}");
                                                        pos += read;

                                                        if pos < buf.capacity() / 2 && read != 0 {
                                                            continue;
                                                        }
                                                        if pos == 0 {
                                                            trace!("Break top!");
                                                            break;
                                                        }
                                                        // Wait for transport capacity about every 10 MiB to
                                                        // avoid unbounded buffering on HTTP/2.
                                                        let data =
                                                            Bytes::copy_from_slice(&buf[..pos]);
                                                        trace!("Writing {:?}", data.len());
                                                        if data.len() < 10_000 {
                                                            trace!("data: {data:?}");
                                                        }
                                                        bytes_since_wait += data.len();
                                                        let r = if bytes_since_wait >= 10 * 1024 * 1024 {
                                                            bytes_since_wait = 0;
                                                            response_pipe
                                                                .send_with_wait(
                                                                    data,
                                                                    10 * 1024 * 1024,
                                                                )
                                                                .await
                                                        } else {
                                                            trace!("Normal send");
                                                            response_pipe.send(data).await
                                                        };
                                                            trace!("senddone");
                                                        pos = 0;
                                                        if read == 0 {
                                                            trace!("end break");
                                                            break;
                                                        }
                                                        match r {
                                                            Ok(()) => {}
                                                            Err(err) => {
                                                                debug!("Failed to stream body from reverse-proxy: {err:?}");
                                                                break;
                                                            }
                                                        }
                                                    }
                                                    Err(err) => {
                                                        warn!(
                                                            "Failed to stream body \
                                                            from reverse connection: {err:?}"
                                                        );
                                                        break;
                                                    }
                                                }
                                            }
                                            trace!("Close!");
                                            let _ = response_pipe.close().await;
                                            trace!("Closed!");
                                        }
                                    ),
                                    len,
                                    )
                                );
                            } else {
                                FatResponse::cache(response)
                            }
                        }
                        Err(err) => {
                            warn!("Got error {err:?}");
                            default_error_response(
                                match err {
                                    GatewayError::Io(_) | GatewayError::Parse(_) => {
                                        StatusCode::BAD_GATEWAY
                                    }
                                    GatewayError::Timeout => StatusCode::GATEWAY_TIMEOUT,
                                },
                                host,
                                None,
                            )
                            .await
                        }
                    };

                    if wait {
                        debug!("Keeping the pipe open!");
                        let future = response_pipe_fut!(
                            response_pipe,
                            _,
                            move |connection: EstablishedConnection| {
                                let udp_connection =
                                    matches!(connection, EstablishedConnection::Udp(_));

                                let mut open_back = ByteProxy::new(response_pipe, connection);
                                debug!("Created open back!");

                                // Add 90 second timeout to UDP connections.
                                let timeout_result = if udp_connection {
                                    tokio::time::timeout(
                                        Duration::from_secs(90),
                                        open_back.channel(),
                                    )
                                    .await
                                } else {
                                    Ok(open_back.channel().await)
                                };

                                if let Ok(r) = timeout_result {
                                    debug!("Open back responded! {r:?}");
                                    if let Err(err) = r {
                                        let _ = tokio::join!(open_back.back.shutdown(), open_back.front.flush());
                                        if !matches!(
                                            err.get_io_kind(),
                                            io::ErrorKind::ConnectionAborted
                                                | io::ErrorKind::ConnectionReset
                                                | io::ErrorKind::BrokenPipe
                                        ) {
                                            warn!("Reverse proxy io error: {err:?}");
                                        }
                                    }
                                }
                            }
                        );

                        response = response
                            .with_future(future)
                            .with_compress(comprash::CompressPreference::None);
                    } else {
                        drop(connection.shutdown().await);
                        drop(connection);
                    }

                    response
                }
            ),
            extensions::Id::new(self.priority, "Reverse proxy").no_override(),
        );
    }
}

pub fn localhost(port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
}
