#!/usr/bin/env python3
from scapy.all import sniff, wrpcap
import sys
import time

if len(sys.argv) < 4:
    print("Uso: python3 sniffer_aux.py <interfaz> <tiempo> <archivo_base>")
    sys.exit(1)

iface = sys.argv[1]
tiempo = int(sys.argv[2])
archivo_base = sys.argv[3]
archivo_pcap = archivo_base + ".pcap"
archivo_txt = archivo_base + "_detalle.txt"

print(f"Capturando en {iface} durante {tiempo}s...")
paquetes = []

def guardar_paquete(pkt):
    paquetes.append(pkt)

sniff(iface=iface, timeout=tiempo, prn=guardar_paquete, store=False)

# Guardar en formato pcap (para gráficos)
wrpcap(archivo_pcap, paquetes)
print(f"Guardado {len(paquetes)} paquetes en {archivo_pcap}")

# Guardar en formato TXT legible
with open(archivo_txt, 'w', encoding='utf-8') as txt:
    txt.write(f"CAPTURA DE TRÁFICO - {time.ctime()}\n")
    txt.write(f"Interfaz: {iface}\n")
    txt.write(f"Duración: {tiempo} segundos\n")
    txt.write(f"Total paquetes: {len(paquetes)}\n")
    txt.write("=" * 80 + "\n\n")
    
    for i, pkt in enumerate(paquetes, 1):
        txt.write(f"Paquete #{i}\n")
        txt.write(f"  Hora: {pkt.time}\n")
        txt.write(f"  Resumen: {pkt.summary()}\n")
        if pkt.haslayer('IP'):
            ip = pkt['IP']
            txt.write(f"  IP: {ip.src} -> {ip.dst}\n")
        if pkt.haslayer('TCP'):
            tcp = pkt['TCP']
            txt.write(f"  TCP: puerto {tcp.sport} -> {tcp.dport}\n")
        if pkt.haslayer('UDP'):
            udp = pkt['UDP']
            txt.write(f"  UDP: puerto {udp.sport} -> {udp.dport}\n")
        if pkt.haslayer('Raw'):
            raw = bytes(pkt['Raw'].load)
            try:
                texto = raw.decode('utf-8', errors='ignore')
                if texto.strip():
                    txt.write(f"  Datos: {texto[:200]}...\n")
            except:
                pass
        txt.write("\n")

print(f"✅ Información detallada guardada en {archivo_txt}")
