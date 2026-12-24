//! The plugin's test SFTP server as a program (feature `fake-server`; core/tests/
//! plugin_sftp_bulk.rs, benchmarks vs OpenSSH): a generated tree behind a real SSH server on
//! 127.0.0.1 and a proxy that delays every byte by half a round trip each way (bandwidth
//! unlimited, requests pipeline like on a WAN). Args: `<dir> <rtt ms> <small files> <big files>
//! <big MiB>`. Tree: `/many/fNNNNN` (1..4000 bytes), `/big/bN`; password `pw`. Writes the
//! client key (`<dir>/id`) and the host's `<dir>/known_hosts` line, prints `port <n>`; keeps
//! `<dir>/reads` (`State::reads`: pipelined READs) and `<dir>/files` (`State::files`: files
//! open at once); exits when stdin closes.
// The plugin's own test server source (no `crate::` paths); not every item is used here.
#[allow(dead_code)]
#[path = "../fake_server.rs"]
mod fake;

use std::io::Read;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Bytes of file `key`, `n` long (differ per name and offset; same formula as the test).
fn data(key: &str, n: usize) -> Vec<u8> {
    let salt = key
        .bytes()
        .fold(0u8, |a, b| a.wrapping_mul(31).wrapping_add(b));
    (0..n)
        .map(|i| (i as u8).wrapping_mul(7) ^ (i >> 9) as u8 ^ salt)
        .collect()
}

/// Copies `from` to `to`, each chunk sent `delay` after it was read.
async fn pump(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    delay: Duration,
) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    tokio::spawn(async move {
        let mut buf = vec![0; 1 << 16];
        while let Ok(n @ 1..) = from.read(&mut buf).await {
            if tx
                .send((Instant::now() + delay, buf[..n].to_vec()))
                .is_err()
            {
                break;
            }
        }
    });
    while let Some((at, b)) = rx.recv().await {
        tokio::time::sleep_until(at.into()).await;
        if to.write_all(&b).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

async fn proxy(l: TcpListener, server: u16, delay: Duration) {
    while let Ok((c, _)) = l.accept().await {
        let Ok(s) = TcpStream::connect(("127.0.0.1", server)).await else {
            continue;
        };
        let _ = (c.set_nodelay(true), s.set_nodelay(true));
        let (cr, cw) = c.into_split();
        let (sr, sw) = s.into_split();
        tokio::spawn(pump(cr, sw, delay));
        tokio::spawn(pump(sr, cw, delay));
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = std::path::PathBuf::from(args.next().expect("dir"));
    let a: Vec<usize> = args.map(|a| a.parse().expect("numbers")).collect();
    let [rtt, many, big, mib] = a[..] else {
        panic!("usage: sftp_fake_server <dir> <rtt ms> <small files> <big files> <big MiB>");
    };
    let st = fake::Shared::default();
    {
        let mut g = st.lock().unwrap();
        g.home = Some("/".into());
        g.readdir_batch = 100; // like OpenSSH
        g.quick_gap = Duration::from_millis(rtt as u64) / 2;
        g.reads_file = Some(dir.join("reads"));
        g.files_file = Some(dir.join("files"));
        g.tree.insert("/many".into(), None);
        g.tree.insert("/big".into(), None);
        for i in 0..many {
            let k = format!("f{i:05}");
            let d = data(&k, (i * 7919) % 4000 + 1);
            g.tree.insert(format!("/many/{k}"), Some(d));
        }
        for i in 0..big {
            let k = format!("b{i}");
            g.tree
                .insert(format!("/big/{k}"), Some(data(&k, mib << 20)));
        }
    }
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let server = fake::ssh_server(&rt, st, "pw");
    let l = rt.block_on(TcpListener::bind("127.0.0.1:0")).expect("bind");
    let port = l.local_addr().expect("port").port();
    rt.spawn(proxy(l, server, Duration::from_millis(rtt as u64) / 2));
    let line = format!("[127.0.0.1]:{port} {}\n", fake::HOST_PUB);
    std::fs::write(dir.join("known_hosts"), line).expect("known_hosts");
    std::fs::write(dir.join("id"), fake::USER_KEY).expect("key");
    println!("port {port}");
    let _ = std::io::stdin().read_to_end(&mut Vec::new());
}
