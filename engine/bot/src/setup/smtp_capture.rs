//! An SMTP server on this computer that keeps every message, for the demo. It never sends mail on.
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use crate::prelude::*;

pub struct SmtpCapture {
    pub url: String,
    messages: Rc<RefCell<Vec<String>>>,
    closed: Signal,
}
impl SmtpCapture {
    pub fn messages(&self) -> Vec<String> {
        self.messages.borrow().clone()
    }
    /// Ends the server and every connection.
    pub fn close(&self) {
        self.closed.abort();
    }
}
impl Drop for SmtpCapture {
    fn drop(&mut self) {
        self.close();
    }
}
pub async fn smtp_capture() -> Result<SmtpCapture> {
    let server = TcpListener::bind(("127.0.0.1", 0)).await?;
    let made = SmtpCapture { url: format!("smtp://127.0.0.1:{}", server.local_addr()?.port()), messages: Rc::default(), closed: Signal::new() };
    let (messages, closed) = (made.messages.clone(), made.closed.clone());
    spawn(async move {
        let _ = closed
            .guard(async {
                loop {
                    let Ok((socket, _)) = server.accept().await else { continue };
                    let (messages, closed) = (messages.clone(), closed.clone());
                    // A client that goes away in the middle is no error here.
                    spawn(async move { drop(closed.guard(talk(socket, messages)).await) });
                }
                #[allow(unreachable_code)]
                Ok(())
            })
            .await;
    });
    Ok(made)
}
async fn talk(mut socket: TcpStream, messages: Rc<RefCell<Vec<String>>>) -> Result<()> {
    socket.write_all(b"220 localhost cState test capture\r\n").await?;
    let (mut buffer, mut part, mut data, mut lines) = (Vec::new(), [0; 8192], false, Vec::new());
    loop {
        let count = socket.read(&mut part).await?;
        if count == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&part[..count]);
        while let Some(end) = buffer.windows(2).position(|two| two == b"\r\n") {
            let line = String::from_utf8_lossy(&buffer[..end]).into_owned();
            buffer.drain(..end + 2);
            let command = line.to_ascii_uppercase();
            let answer = if data && line == "." {
                messages.borrow_mut().push(std::mem::take(&mut lines).join("\r\n"));
                data = false;
                "250 captured\r\n"
            } else if data {
                lines.push(line.strip_prefix('.').filter(|rest| rest.starts_with('.')).map_or(line.clone(), str::to_string));
                continue;
            } else if command.starts_with("EHLO") || command.starts_with("HELO") {
                "250 localhost\r\n"
            } else if command == "DATA" {
                data = true;
                "354 End with dot\r\n"
            } else if command == "QUIT" {
                socket.write_all(b"221 goodbye\r\n").await?;
                socket.shutdown().await?;
                continue;
            } else {
                "250 OK\r\n"
            };
            socket.write_all(answer.as_bytes()).await?;
        }
    }
}
