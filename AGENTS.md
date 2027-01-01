# My learnings

- This repository is a Cargo workspace; the root crate contains Kvarn's server and request handling, while reusable extensions are in `extensions/`.
- Request-body and protocol abstractions live in `src/application.rs`; HTTP/1 parsing and writing utilities live in `async/src/lib.rs`.
