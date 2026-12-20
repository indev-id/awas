//! A small fake web server.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{Receiver, channel};

/// Answers each request with the next status and body, and passes on what it got.
pub fn server(answers: Vec<(u16, String)>) -> (String, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for (status, body) in answers {
            let (mut stream, _) = listener.accept().unwrap();
            let mut text = String::new();
            let mut buffer = [0; 65_536];
            loop {
                let n = stream.read(&mut buffer).unwrap();
                text += &String::from_utf8_lossy(&buffer[..n]);
                let Some((head, sent)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let head = head.to_lowercase();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "));
                let length = length.map_or(0, |l| l.trim().parse().unwrap());
                if n == 0 || sent.len() >= length {
                    break;
                }
            }
            // Passed on before the answer, so a test sees every request that awas got an answer to.
            tx.send(text).unwrap();
            write!(stream, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    (url, rx)
}
