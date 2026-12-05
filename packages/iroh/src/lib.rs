use std::future::Future;
use std::ptr;
use std::slice;
use std::time::Duration;

use iroh::address_lookup::{DnsAddressLookup, PkarrPublisher};
use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use tokio::runtime::Runtime;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

const ALPN: &[u8] = b"saltus/1";
const FAILED: i32 = -1;
const CANCELED: i32 = -2;
const ONLINE_TIMEOUT: Duration = Duration::from_secs(5);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_TIMEOUT: Duration = Duration::from_secs(10);

struct Iroh {
    runtime: Runtime,
    endpoint: Endpoint,
    use_relays: bool,
    cancel: CancellationToken,
    connection: Mutex<Option<Connection>>,
    send: Mutex<Option<SendStream>>,
    receive: Mutex<Option<RecvStream>>,
}

impl Iroh {
    // SECURITY: only a long-term key is announced or looked up; throwaway keys stay unlisted.
    fn open(use_relays: bool, long_term: Option<SecretKey>) -> Option<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .ok()?;

        let relay_mode = if use_relays {
            RelayMode::Default
        } else {
            RelayMode::Disabled
        };
        let mut builder = Endpoint::builder(presets::Minimal)
            .relay_mode(relay_mode)
            .alpns(vec![ALPN.to_vec()]);

        let findable = long_term.is_some();
        if let Some(key) = long_term {
            builder = builder.secret_key(key);
            if use_relays {
                builder = builder
                    .address_lookup(PkarrPublisher::n0_dns())
                    .address_lookup(DnsAddressLookup::n0_dns());
            }
        }

        let endpoint = runtime.block_on(async {
            let endpoint = builder.bind().await.ok()?;

            // NOTE: a network without multicast still has the other ways of finding a peer.
            if findable
                && let Ok(mdns) = MdnsAddressLookup::builder().build(endpoint.id())
                && let Ok(lookups) = endpoint.address_lookup()
            {
                lookups.add(mdns);
            }
            Some(endpoint)
        })?;

        Some(Self {
            runtime,
            endpoint,
            use_relays,
            cancel: CancellationToken::new(),
            connection: Mutex::new(None),
            send: Mutex::new(None),
            receive: Mutex::new(None),
        })
    }

    fn run<T>(&self, future: impl Future<Output = Option<T>>) -> Result<T, i32> {
        self.runtime.block_on(async {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => Err(CANCELED),
                output = future => output.ok_or(FAILED),
            }
        })
    }

    async fn keep(&self, connection: Connection, send: SendStream, receive: RecvStream) {
        *self.connection.lock().await = Some(connection);
        *self.send.lock().await = Some(send);
        *self.receive.lock().await = Some(receive);
    }

    // SECURITY: asking again turns the previous peer away, and one that opens no stream cannot
    // keep others waiting for ever.
    async fn accept(&self) -> Option<()> {
        if let Some(refused) = self.connection.lock().await.take() {
            refused.close(1u32.into(), b"refused");
        }

        loop {
            let incoming = self.endpoint.accept().await?;
            let Ok(connection) = incoming.await else {
                continue;
            };
            let stream = tokio::time::timeout(STREAM_TIMEOUT, connection.accept_bi()).await;
            let Ok(Ok((send, receive))) = stream else {
                continue;
            };

            self.keep(connection, send, receive).await;
            return Some(());
        }
    }

    async fn connect(&self, address: EndpointAddr) -> Option<()> {
        let connection = self.endpoint.connect(address, ALPN).await.ok()?;
        let (send, receive) = connection.open_bi().await.ok()?;

        self.keep(connection, send, receive).await;
        Some(())
    }

    // NOTE: the last bytes written must reach the peer before the connection goes away.
    async fn shutdown(&self) {
        if !self.cancel.is_cancelled()
            && let Some(mut send) = self.send.lock().await.take()
            && send.finish().is_ok()
        {
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, send.stopped()).await;
        }

        // NOTE: an endpoint that met nobody has nothing to flush, and closing it takes a while.
        let Some(connection) = self.connection.lock().await.take() else {
            return;
        };
        connection.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, self.endpoint.close()).await;
    }
}

// SECURITY: the contract is `saltus_iroh.h`: handles come from `open`, buffers hold what their
// lengths say, only `cancel` may run beside another call, and nothing follows `close`.
#[unsafe(no_mangle)]
extern "C" fn saltus_iroh_open(use_relays: bool, secret_key: *const [u8; 32]) -> *mut Iroh {
    let long_term = unsafe { secret_key.as_ref() }.map(SecretKey::from_bytes);

    match Iroh::open(use_relays, long_term) {
        Some(iroh) => Box::into_raw(Box::new(iroh)),
        None => ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn saltus_iroh_address(
    iroh: *const Iroh,
    out: *mut u8,
    capacity: usize,
) -> isize {
    let iroh = unsafe { &*iroh };

    let address = iroh.run(async {
        if iroh.use_relays {
            let _ = tokio::time::timeout(ONLINE_TIMEOUT, iroh.endpoint.online()).await;
        }
        serde_json::to_vec(&iroh.endpoint.addr()).ok()
    });

    match address {
        Ok(json) if json.len() <= capacity => {
            unsafe {
                ptr::copy_nonoverlapping(json.as_ptr(), out, json.len());
            }
            json.len() as isize
        }
        Ok(_) => FAILED as isize,
        Err(code) => code as isize,
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn saltus_iroh_accept(iroh: *const Iroh) -> i32 {
    let iroh = unsafe { &*iroh };
    iroh.run(iroh.accept()).map_or_else(|code| code, |()| 0)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn saltus_iroh_connect(
    iroh: *const Iroh,
    address: *const u8,
    length: usize,
) -> i32 {
    let iroh = unsafe { &*iroh };
    let json = unsafe { slice::from_raw_parts(address, length) };
    let Ok(address) = serde_json::from_slice::<EndpointAddr>(json) else {
        return FAILED;
    };

    iroh.run(iroh.connect(address))
        .map_or_else(|code| code, |()| 0)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn saltus_iroh_read(iroh: *const Iroh, out: *mut u8, capacity: usize) -> isize {
    let iroh = unsafe { &*iroh };
    let buffer = unsafe { slice::from_raw_parts_mut(out, capacity) };

    let read = iroh.run(async {
        let mut receive = iroh.receive.lock().await;
        match receive.as_mut()?.read(buffer).await {
            Ok(length) => Some(length.unwrap_or(0)),
            Err(_) => None,
        }
    });

    read.map_or_else(|code| code as isize, |length| length as isize)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn saltus_iroh_write(iroh: *const Iroh, data: *const u8, length: usize) -> i32 {
    let iroh = unsafe { &*iroh };
    let bytes = unsafe { slice::from_raw_parts(data, length) };

    let written = iroh.run(async {
        let mut send = iroh.send.lock().await;
        send.as_mut()?.write_all(bytes).await.ok()
    });

    written.map_or_else(|code| code, |()| 0)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn saltus_iroh_remote(iroh: *const Iroh, out: *mut [u8; 32]) -> i32 {
    let iroh = unsafe { &*iroh };

    iroh.runtime.block_on(async {
        match iroh.connection.lock().await.as_ref() {
            Some(connection) => {
                unsafe {
                    out.write(*connection.remote_id().as_bytes());
                }
                0
            }
            None => FAILED,
        }
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn saltus_iroh_relayed(iroh: *const Iroh) -> bool {
    let iroh = unsafe { &*iroh };

    iroh.runtime.block_on(async {
        let connection = iroh.connection.lock().await;
        connection.as_ref().is_some_and(|connection| {
            connection
                .paths()
                .iter()
                .any(|path| path.is_selected() && path.is_relay())
        })
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn saltus_iroh_cancel(iroh: *const Iroh) {
    unsafe { &*iroh }.cancel.cancel();
}

#[unsafe(no_mangle)]
unsafe extern "C" fn saltus_iroh_close(iroh: *mut Iroh) {
    let iroh = unsafe { Box::from_raw(iroh) };
    iroh.runtime.block_on(iroh.shutdown());
}
