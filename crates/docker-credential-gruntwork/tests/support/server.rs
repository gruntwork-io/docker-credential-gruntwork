//! A fake token endpoint that answers each connection with the next canned response,
//! then stops listening. Each response redirects back to the server, so a followed redirect
//! finds it closed.

use std::io::{self, BufRead, BufReader, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// How long the server waits for all its requests.
const WAIT: Duration = Duration::from_secs(5);

/// A request the server received: its request line and `Authorization` header.
#[derive(Debug, Clone)]
pub(crate) struct Request {
    pub(crate) line: String,
    pub(crate) authorization: Option<String>,
}

#[derive(Debug)]
pub(crate) struct FakeServer {
    /// The API base URL, `http://127.0.0.1:<port>/api/v1`.
    pub(crate) base_url: String,
    requests: Arc<Mutex<Vec<Request>>>,
    server: JoinHandle<io::Result<()>>,
}

impl FakeServer {
    pub(crate) fn start(responses: Vec<(u16, String)>) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let base_url = format!("http://{}/api/v1", listener.local_addr()?);
        let location = format!("{base_url}/registry/token");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let deadline = Instant::now() + WAIT;
        let server = thread::spawn(move || {
            for (status, body) in responses {
                let mut stream = accept(&listener, deadline)?;
                let request = read_request(&mut BufReader::new(&stream))?;
                recorded
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(request);
                write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                     Location: {location}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )?;
            }
            Ok(())
        });
        Ok(Self {
            base_url,
            requests,
            server,
        })
    }

    /// Waits for every canned response to be served, then returns the requests.
    pub(crate) fn finish(self) -> io::Result<Vec<Request>> {
        self.server
            .join()
            .map_err(|_panic| io::Error::other("the fake server panicked"))??;
        Ok(self
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone())
    }
}

/// Waits for a connection until `deadline`, so a request that never comes fails the test.
fn accept(listener: &TcpListener, deadline: Instant) -> io::Result<TcpStream> {
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "no request reached the fake server",
    ))
}

fn read_request(reader: &mut impl BufRead) -> io::Result<Request> {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut authorization = None;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header)?;
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("authorization")
        {
            authorization = Some(value.trim().to_owned());
        }
    }
    Ok(Request {
        line: line.trim_end().to_owned(),
        authorization,
    })
}
