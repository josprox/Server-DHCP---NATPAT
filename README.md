# Servidor DHCP Concurrente y NAT/PAT de Alto Rendimiento en Kernel

Este proyecto proporciona un servidor **DHCP dinámico de bajo nivel desarrollado en Rust** utilizando `tokio` para concurrencia asíncrona y sockets UDP nativos (puertos 67/68), junto con **aprovisionamiento automático de enrutamiento y NAT/PAT (Masquerade) a nivel de Kernel** en Windows 11 y Ubuntu Linux.

Permite transformar una máquina anfitriona (conectada a Internet vía USB Tethering de un celular) en un **Gateway/Router principal**, convirtiendo cualquier router o access point secundario sin DHCP en un **Switch de Capa 2**.

---

## 🚀 Características Principales

- **Servidor DHCP Asíncrono de Cero Inflado (Zero-Bloat)**: Implementa la especificación RFC 2131/2132 en Rust puro sobre Tokio.
- **Máquina de Estados DORA**: Procesa eficientemente paquetes `DHCPDISCOVER`, `DHCPOFFER`, `DHCPREQUEST`, `DHCPACK` y `DHCPNAK`.
- **Aprovisionamiento Automático de Red**: Detecta interfaces de red (Wi-Fi/LAN y USB Tethering) y configura IPs fijas en tiempo de ejecución.
- **NAT/PAT en Espacio de Kernel**: Evita cuellos de botella en userspace mediante reglas nativas de Kernel (`New-NetNat` en Windows / `iptables` MASQUERADE en Linux).
- **Apagado y Restauración con Tecla Única (`q`)**: Captura la tecla `q` en tiempo real (`Raw Mode`) sin presionar `Enter`, deteniendo el servidor y restaurando automáticamente el Wi-Fi a cliente DHCP y eliminando las reglas NAT.
- **Pausa de Confirmación**: Mantiene la ventana abierta al finalizar para revisar logs antes de salir.

---

## 🛠️ Requisitos Previos

- **Rust / Cargo**: Versión 1.70 o superior.
- **Permisos Administrador/Root**: Necesarios para enlace al puerto privilegiado UDP 67 y modificación de tablas de enrutamiento/NAT del OS.

---

## 💻 Compilación y Ejecución

### 1. Compilar el proyecto

```bash
cargo build --release
```

El binario de producción se generará en `./target/release/dhcp_server` (o `dhcp_server.exe` en Windows).

### 2. Ejecutar el servicio

Abre una terminal con **privilegios de Administrador** (PowerShell en Windows o `sudo` en Linux) y ejecuta:

```powershell
# En Windows (PowerShell Administrador)
.\target\release\dhcp_server.exe

# En Linux (Root / Sudo)
sudo ./target/release/dhcp_server
```

---

## 🌐 Flujo de Operación y Topología

```
[ Celular (WAN / USB Tethering) ]
             │
      (USB Tethering)
             ▼
[ Tu PC (Gateway 192.168.1.1 + DHCP Rust + NAT Kernel) ]
             │
      (Wi-Fi / Ethernet)
             ▼
[ Router Secundario (Sin DHCP - Actuando como Switch) ]
             │
      (Red Local 192.168.1.0/24)
             ▼
[ Dispositivos Clientes (TV, Móviles, PCs) ]
```

1. Al arrancar, el programa detecta tu tarjeta Wi-Fi y le asigna la IP `192.168.1.1`.
2. Configura las reglas NAT a nivel Kernel redirigiendo el tráfico hacia la interfaz USB del celular.
3. Asigna dinámicamente IPs en el rango `192.168.1.50 - 100` a todos los clientes conectados a la red local.
4. Al presionar **`q`**, se remueven las reglas NAT, se reactiva el cliente DHCP de la tarjeta Wi-Fi y se solicita confirmar con `ENTER` para cerrar.

---

## 📁 Estructura del Código

- [`Cargo.toml`](Cargo.toml): Configuración del paquete y dependencias (`tokio`, `crossterm`).
- [`src/main.rs`](src/main.rs): Lógica de parsing de tramas DHCP, pool de concesiones (leases), aprovisionamiento de interfaces de red del sistema operativo y manejo de ciclo de vida con captura de teclado en modo raw.
- [`.gitignore`](.gitignore): Exclusión de artefactos de compilación (`/target`) y archivos de log.
