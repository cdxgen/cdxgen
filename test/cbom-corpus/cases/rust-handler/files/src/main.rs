use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use aws_lc_rs::digest;

fn fingerprint(payload: &[u8]) -> digest::Digest {
    digest::digest(&digest::SHA512, payload)
}

fn handle_upload(mut stream: TcpStream) -> std::io::Result<()> {
    let mut body = [0u8; 4096];
    let read = stream.read(&mut body)?;
    let sum = fingerprint(&body[..read]);
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n")?;
    stream.write_all(sum.as_ref())
}

fn main() -> std::io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:8080")?;
    for stream in listener.incoming() {
        handle_upload(stream?)?;
    }
    Ok(())
}
