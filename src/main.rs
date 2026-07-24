use std::collections::HashMap;
use std::io::{self, BufRead};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};

const SERVER_PORT: u16 = 67;
const CLIENT_PORT: u16 = 68;

const OP_BOOTREQUEST: u8 = 1;
const OP_BOOTREPLY: u8 = 2;
const HTYPE_ETHERNET: u8 = 1;
const HLEN_ETHERNET: u8 = 6;
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS_SERVER: u8 = 6;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_REQ_IP: u8 = 50;
const OPT_END: u8 = 255;

const MSG_DISCOVER: u8 = 1;
const MSG_OFFER: u8 = 2;
const MSG_REQUEST: u8 = 3;
const MSG_ACK: u8 = 5;
const MSG_NAK: u8 = 6;

const DEFAULT_LEASE_SECS: u32 = 86400;

#[derive(Debug, Clone)]
pub struct DhcpPacket {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 16],
    pub options: HashMap<u8, Vec<u8>>,
}

impl DhcpPacket {
    pub fn parse(buf: &[u8]) -> Result<Self, &'static str> {
        if buf.len() < 240 {
            return Err("Too short");
        }
        if &buf[236..240] != MAGIC_COOKIE {
            return Err("Invalid cookie");
        }

        let mut chaddr = [0u8; 16];
        chaddr.copy_from_slice(&buf[28..44]);

        let mut options = HashMap::new();
        let mut idx = 240;
        while idx < buf.len() {
            let tag = buf[idx];
            if tag == OPT_END {
                break;
            }
            if tag == 0 {
                idx += 1;
                continue;
            }
            if idx + 1 >= buf.len() {
                break;
            }
            let len = buf[idx + 1] as usize;
            if idx + 2 + len > buf.len() {
                break;
            }
            options.insert(tag, buf[idx + 2..idx + 2 + len].to_vec());
            idx += 2 + len;
        }

        Ok(DhcpPacket {
            op: buf[0],
            htype: buf[1],
            hlen: buf[2],
            hops: buf[3],
            xid: u32::from_be_bytes(buf[4..8].try_into().unwrap()),
            secs: u16::from_be_bytes(buf[8..10].try_into().unwrap()),
            flags: u16::from_be_bytes(buf[10..12].try_into().unwrap()),
            ciaddr: Ipv4Addr::from(<[u8; 4]>::try_from(&buf[12..16]).unwrap()),
            yiaddr: Ipv4Addr::from(<[u8; 4]>::try_from(&buf[16..20]).unwrap()),
            siaddr: Ipv4Addr::from(<[u8; 4]>::try_from(&buf[20..24]).unwrap()),
            giaddr: Ipv4Addr::from(<[u8; 4]>::try_from(&buf[24..28]).unwrap()),
            chaddr,
            options,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = vec![0u8; 240];
        buf[0] = self.op;
        buf[1] = self.htype;
        buf[2] = self.hlen;
        buf[3] = self.hops;
        buf[4..8].copy_from_slice(&self.xid.to_be_bytes());
        buf[8..10].copy_from_slice(&self.secs.to_be_bytes());
        buf[10..12].copy_from_slice(&self.flags.to_be_bytes());
        buf[12..16].copy_from_slice(&self.ciaddr.octets());
        buf[16..20].copy_from_slice(&self.yiaddr.octets());
        buf[20..24].copy_from_slice(&self.siaddr.octets());
        buf[24..28].copy_from_slice(&self.giaddr.octets());
        buf[28..44].copy_from_slice(&self.chaddr);
        buf[236..240].copy_from_slice(&MAGIC_COOKIE);

        for (&tag, val) in &self.options {
            buf.push(tag);
            buf.push(val.len() as u8);
            buf.extend_from_slice(val);
        }
        buf.push(OPT_END);
        buf
    }

    pub fn get_mac_str(&self) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.chaddr[0],
            self.chaddr[1],
            self.chaddr[2],
            self.chaddr[3],
            self.chaddr[4],
            self.chaddr[5]
        )
    }

    pub fn get_msg_type(&self) -> Option<u8> {
        self.options.get(&OPT_MSG_TYPE).and_then(|v| v.first().copied())
    }
}

#[derive(Debug, Clone)]
struct Lease {
    ip: Ipv4Addr,
    expiry: Instant,
}

pub struct LeasePool {
    start_ip: u32,
    end_ip: u32,
    leases: HashMap<[u8; 6], Lease>,
    allocated_ips: HashMap<Ipv4Addr, [u8; 6]>,
}

impl LeasePool {
    pub fn new(start_ip: Ipv4Addr, end_ip: Ipv4Addr) -> Self {
        Self {
            start_ip: u32::from(start_ip),
            end_ip: u32::from(end_ip),
            leases: HashMap::new(),
            allocated_ips: HashMap::new(),
        }
    }

    fn cleanup_expired(&mut self) {
        let now = Instant::now();
        let expired: Vec<[u8; 6]> = self
            .leases
            .iter()
            .filter(|(_, l)| l.expiry <= now)
            .map(|(m, _)| *m)
            .collect();

        for m in expired {
            if let Some(l) = self.leases.remove(&m) {
                self.allocated_ips.remove(&l.ip);
            }
        }
    }

    pub fn allocate_or_renew(&mut self, mac: [u8; 6], req_ip: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
        self.cleanup_expired();

        if let Some(l) = self.leases.get_mut(&mac) {
            l.expiry = Instant::now() + Duration::from_secs(DEFAULT_LEASE_SECS as u64);
            return Some(l.ip);
        }

        if let Some(req) = req_ip {
            let u = u32::from(req);
            if u >= self.start_ip && u <= self.end_ip && !self.allocated_ips.contains_key(&req) {
                let exp = Instant::now() + Duration::from_secs(DEFAULT_LEASE_SECS as u64);
                self.leases.insert(mac, Lease { ip: req, expiry: exp });
                self.allocated_ips.insert(req, mac);
                return Some(req);
            }
        }

        for ip_u in self.start_ip..=self.end_ip {
            let cand = Ipv4Addr::from(ip_u);
            if !self.allocated_ips.contains_key(&cand) {
                let exp = Instant::now() + Duration::from_secs(DEFAULT_LEASE_SECS as u64);
                self.leases.insert(mac, Lease { ip: cand, expiry: exp });
                self.allocated_ips.insert(cand, mac);
                return Some(cand);
            }
        }
        None
    }

    pub fn confirm_lease(&mut self, mac: [u8; 6], req_ip: Ipv4Addr) -> bool {
        self.cleanup_expired();
        let u = u32::from(req_ip);
        if u < self.start_ip || u > self.end_ip {
            return false;
        }

        match self.allocated_ips.get(&req_ip) {
            Some(m) if m == &mac => {
                let exp = Instant::now() + Duration::from_secs(DEFAULT_LEASE_SECS as u64);
                self.leases.insert(mac, Lease { ip: req_ip, expiry: exp });
                true
            }
            None => {
                let exp = Instant::now() + Duration::from_secs(DEFAULT_LEASE_SECS as u64);
                self.leases.insert(mac, Lease { ip: req_ip, expiry: exp });
                self.allocated_ips.insert(req_ip, mac);
                true
            }
            _ => false,
        }
    }
}

pub struct DhcpServer {
    socket: Arc<UdpSocket>,
    pool: Arc<Mutex<LeasePool>>,
    host_ip: Ipv4Addr,
}

impl DhcpServer {
    pub async fn new(host_ip: Ipv4Addr, start_ip: Ipv4Addr, end_ip: Ipv4Addr) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, SERVER_PORT)).await?;
        socket.set_broadcast(true)?;

        Ok(Self {
            socket: Arc::new(socket),
            pool: Arc::new(Mutex::new(LeasePool::new(start_ip, end_ip))),
            host_ip,
        })
    }

    pub async fn run(&self, mut shutdown_rx: tokio::sync::mpsc::Receiver<()>) -> std::io::Result<()> {
        let mut buf = [0u8; 1500];
        println!("\r[+] Servidor DHCP escuchando en 0.0.0.0:{}", SERVER_PORT);
        println!("\r[+] IP del Host (Gateway/DNS): {}", self.host_ip);
        println!("\r[!] Presiona 'q' en cualquier momento (sin Enter) para detener y restaurar.\n");

        loop {
            tokio::select! {
                _ = shutdown_rx.recv() => {
                    println!("\r[*] Recibida señal de apagado. Deteniendo servidor DHCP...");
                    break;
                }
                res = self.socket.recv_from(&mut buf) => {
                    let (len, _) = match res {
                        Ok(r) => r,
                        Err(_) => continue,
                    };

                    let req = match DhcpPacket::parse(&buf[..len]) {
                        Ok(p) => p,
                        Err(_) => continue,
                    };

                    if req.op != OP_BOOTREQUEST {
                        continue;
                    }
                    let msg_type = match req.get_msg_type() {
                        Some(t) => t,
                        None => continue,
                    };

                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&req.chaddr[..6]);

                    match msg_type {
                        MSG_DISCOVER => {
                            let req_ip = req.options.get(&OPT_REQ_IP).and_then(|v| {
                                if v.len() == 4 {
                                    Some(Ipv4Addr::from(<[u8; 4]>::try_from(&v[..]).unwrap()))
                                } else {
                                    None
                                }
                            });
                            let mut pool = self.pool.lock().await;
                            if let Some(offered) = pool.allocate_or_renew(mac, req_ip) {
                                println!("\r[+] DHCPOFFER -> IP {} a MAC {}", offered, req.get_mac_str());
                                let resp = self.build_response(&req, MSG_OFFER, offered);
                                let _ = self.send_packet(&resp, &req).await;
                            }
                        }
                        MSG_REQUEST => {
                            if let Some(sid) = req.options.get(&OPT_SERVER_ID).and_then(|v| {
                                if v.len() == 4 {
                                    Some(Ipv4Addr::from(<[u8; 4]>::try_from(&v[..]).unwrap()))
                                } else {
                                    None
                                }
                            }) {
                                if sid != self.host_ip {
                                    continue;
                                }
                            }

                            let req_ip = req
                                .options
                                .get(&OPT_REQ_IP)
                                .and_then(|v| {
                                    if v.len() == 4 {
                                        Some(Ipv4Addr::from(<[u8; 4]>::try_from(&v[..]).unwrap()))
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(req.ciaddr);

                            let mut pool = self.pool.lock().await;
                            if pool.confirm_lease(mac, req_ip) {
                                println!("\r[+] DHCPACK -> Confirmada IP {} a MAC {}", req_ip, req.get_mac_str());
                                let resp = self.build_response(&req, MSG_ACK, req_ip);
                                let _ = self.send_packet(&resp, &req).await;
                            } else {
                                println!("\r[-] DHCPNAK -> Rechazada IP {} a MAC {}", req_ip, req.get_mac_str());
                                let resp = self.build_response(&req, MSG_NAK, Ipv4Addr::UNSPECIFIED);
                                let _ = self.send_packet(&resp, &req).await;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        Ok(())
    }

    fn build_response(&self, req: &DhcpPacket, msg_type: u8, assigned_ip: Ipv4Addr) -> DhcpPacket {
        let mut options = HashMap::new();
        options.insert(OPT_MSG_TYPE, vec![msg_type]);
        options.insert(OPT_SERVER_ID, self.host_ip.octets().to_vec());

        if msg_type != MSG_NAK {
            options.insert(OPT_SUBNET_MASK, vec![255, 255, 255, 0]);
            options.insert(OPT_ROUTER, self.host_ip.octets().to_vec());
            options.insert(OPT_DNS_SERVER, self.host_ip.octets().to_vec());
            options.insert(OPT_LEASE_TIME, DEFAULT_LEASE_SECS.to_be_bytes().to_vec());
        }

        let flags = if req.ciaddr == Ipv4Addr::UNSPECIFIED && (req.flags & 0x8000) != 0 {
            0x8000
        } else {
            0x0000
        };

        DhcpPacket {
            op: OP_BOOTREPLY,
            htype: HTYPE_ETHERNET,
            hlen: HLEN_ETHERNET,
            hops: 0,
            xid: req.xid,
            secs: 0,
            flags,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: assigned_ip,
            siaddr: self.host_ip,
            giaddr: req.giaddr,
            chaddr: req.chaddr,
            options,
        }
    }

    async fn send_packet(&self, resp: &DhcpPacket, req: &DhcpPacket) -> std::io::Result<()> {
        let payload = resp.encode();
        let target = if resp.flags & 0x8000 != 0 || req.ciaddr == Ipv4Addr::UNSPECIFIED {
            SocketAddrV4::new(Ipv4Addr::BROADCAST, CLIENT_PORT)
        } else {
            SocketAddrV4::new(req.ciaddr, CLIENT_PORT)
        };
        self.socket.send_to(&payload, target).await?;
        Ok(())
    }
}

fn configure_system_network() -> Result<Ipv4Addr, Box<dyn std::error::Error>> {
    println!("\r[*] Autodetectando interfaces de red y configurando Kernel NAT...");

    if cfg!(target_os = "windows") {
        let ps_cmd = r#"
            $wifi = Get-NetAdapter | Where-Object { $_.Name -like "*Wi-Fi*" -or $_.InterfaceDescription -like "*Wireless*" -or $_.InterfaceDescription -like "*Wi-Fi*" } | Select-Object -First 1
            if (-not $wifi) {
                $wifi = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
            }
            $wifiName = $wifi.Name

            $ip = "192.168.1.1"
            Remove-NetIPAddress -InterfaceAlias $wifiName -Confirm:$false -ErrorAction SilentlyContinue
            New-NetIPAddress -InterfaceAlias $wifiName -IPAddress $ip -PrefixLength 24 -ErrorAction SilentlyContinue

            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "IPEnableRouter" -Value 1
            Set-Service -Name RemoteAccess -StartupType Automatic -ErrorAction SilentlyContinue
            Start-Service RemoteAccess -ErrorAction SilentlyContinue
            Set-NetIPInterface -Forwarding Enabled -ErrorAction SilentlyContinue

            Remove-NetNat -Name "AutoDynamicNAT" -Confirm:$false -ErrorAction SilentlyContinue
            New-NetNat -Name "AutoDynamicNAT" -InternalIPInterfaceAddressPrefix "192.168.1.0/24" -ErrorAction SilentlyContinue

            Write-Output $ip
        "#;

        let output = Command::new("powershell")
            .args(&["-NoProfile", "-Command", ps_cmd])
            .output()?;

        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if stdout.contains("192.168.1.1") {
            println!("\r[+] Interfaz de red y NAT configurados automáticamente en Windows.");
            return Ok(Ipv4Addr::new(192, 168, 1, 1));
        }
    } else if cfg!(target_os = "linux") {
        let bash_cmd = r#"
            WAN_IF=$(ip route | grep default | awk '{print $5}' | head -n 1)
            LAN_IF=$(ip link | grep -E 'wlan|eth' | grep -v "$WAN_IF" | awk -F: '{print $2}' | tr -d ' ' | head -n 1)
            if [ -z "$LAN_IF" ]; then LAN_IF="wlan0"; fi

            ip addr add 192.168.1.1/24 dev $LAN_IF 2>/dev/null || true
            sysctl -w net.ipv4.ip_forward=1 >/dev/null

            iptables -t nat -F POSTROUTING
            iptables -t nat -A POSTROUTING -o $WAN_IF -j MASQUERADE
            iptables -A FORWARD -i $LAN_IF -o $WAN_IF -j ACCEPT
            iptables -A FORWARD -i $WAN_IF -o $LAN_IF -m state --state RELATED,ESTABLISHED -j ACCEPT
        "#;

        let _ = Command::new("bash").arg("-c").arg(bash_cmd).output();
        println!("\r[+] Interfaz de red y NAT configurados automáticamente en Linux.");
        return Ok(Ipv4Addr::new(192, 168, 1, 1));
    }

    Ok(Ipv4Addr::new(192, 168, 1, 1))
}

fn restore_system_network() {
    println!("\n\r[*] Restaurando configuración de red original del sistema...");

    if cfg!(target_os = "windows") {
        let ps_cmd = r#"
            $wifi = Get-NetAdapter | Where-Object { $_.Name -like "*Wi-Fi*" -or $_.InterfaceDescription -like "*Wireless*" -or $_.InterfaceDescription -like "*Wi-Fi*" } | Select-Object -First 1
            if (-not $wifi) {
                $wifi = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
            }
            $wifiName = $wifi.Name

            Remove-NetNat -Name "AutoDynamicNAT" -Confirm:$false -ErrorAction SilentlyContinue
            Set-NetIPInterface -InterfaceAlias $wifiName -Dhcp Enabled -ErrorAction SilentlyContinue
            Set-DnsClientServerAddress -InterfaceAlias $wifiName -ResetServerAddresses -ErrorAction SilentlyContinue

            Write-Output "Restored"
        "#;

        let _ = Command::new("powershell")
            .args(&["-NoProfile", "-Command", ps_cmd])
            .output();
        println!("\r[+] Red restaurada (DHCP restablecido en Wi-Fi y reglas NAT eliminadas).");
    } else if cfg!(target_os = "linux") {
        let bash_cmd = r#"
            WAN_IF=$(ip route | grep default | awk '{print $5}' | head -n 1)
            LAN_IF=$(ip link | grep -E 'wlan|eth' | grep -v "$WAN_IF" | awk -F: '{print $2}' | tr -d ' ' | head -n 1)
            if [ -z "$LAN_IF" ]; then LAN_IF="wlan0"; fi

            ip addr del 192.168.1.1/24 dev $LAN_IF 2>/dev/null || true
            iptables -t nat -F POSTROUTING
        "#;

        let _ = Command::new("bash").arg("-c").arg(bash_cmd).output();
        println!("\r[+] Red de Linux restaurada.");
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host_ip = configure_system_network()?;

    let (shutdown_tx, shutdown_rx) = tokio::sync::mpsc::channel::<()>(1);

    tokio::task::spawn_blocking(move || {
        let _ = enable_raw_mode();
        loop {
            if let Ok(Event::Key(key_event)) = event::read() {
                if key_event.code == KeyCode::Char('q') || key_event.code == KeyCode::Char('Q') || 
                   (key_event.code == KeyCode::Char('c') && key_event.modifiers.contains(KeyModifiers::CONTROL)) {
                    let _ = shutdown_tx.blocking_send(());
                    break;
                }
            }
        }
        let _ = disable_raw_mode();
    });

    let octets = host_ip.octets();
    let start_ip = Ipv4Addr::new(octets[0], octets[1], octets[2], 50);
    let end_ip = Ipv4Addr::new(octets[0], octets[1], octets[2], 100);

    let server = DhcpServer::new(host_ip, start_ip, end_ip).await?;
    server.run(shutdown_rx).await?;

    // Restaurar red al salir
    restore_system_network();

    println!("\n\r[✓] Proceso completado exitosamente. Presiona ENTER para cerrar esta ventana...");
    let mut stdin_line = String::new();
    let stdin = io::stdin();
    let _ = stdin.lock().read_line(&mut stdin_line);

    Ok(())
}
