"""
PCAP Packet Analyser using Scapy

A beginner-friendly tool for analysing network packet captures (PCAP files).
Extracts basic metadata from packets and provides a summary summary.

Usage:
    python src/packet_analyzer.py <path_to_pcap_file>

Dependencies:
    - scapy (>=2.8.0, already installed in this project)
"""

import sys
from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP


def get_protocol_name(packet):
    """
    Determine the protocol name for a given packet.

    Checks for TCP, UDP, and ICMP in order.
    Returns 'Other' if no recognized transport protocol is found.

    Args:
        packet: A Scapy packet object.

    Returns:
        str: One of 'TCP', 'UDP', 'ICMP', or 'Other'.
    """
    if TCP in packet:
        return "TCP"
    elif UDP in packet:
        return "UDP"
    elif ICMP in packet:
        return "ICMP"
    else:
        return "Other"


def get_ip_addresses(packet):
    """
    Extract source and destination IP addresses from a packet.

    Supports both IPv4 (IP) and IPv6 (IPv6) layers.
    Returns (None, None) if neither layer is present.

    Args:
        packet: A Scapy packet object.

    Returns:
        tuple: (src_ip, dst_ip) where each is a string or None.
    """
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        return src_ip, dst_ip
    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst
        return src_ip, dst_ip
    return None, None


def get_ports(packet):
    """
    Extract source and destination ports from a packet.

    Returns (None, None) if the packet does not have a transport layer
    with port information (e.g., ICMP, or IP-only packets).

    Args:
        packet: A Scapy packet object.

    Returns:
        tuple: (src_port, dst_port) where each is an int or None.
    """
    if TCP in packet:
        return packet[TCP].sport, packet[TCP].dport
    elif UDP in packet:
        return packet[UDP].sport, packet[UDP].dport
    return None, None


def get_packet_size(packet):
    """
    Get the total size of the packet in bytes.

    Scapy stores the raw packet length in the `len` attribute.

    Args:
        packet: A Scapy packet object.

    Returns:
        int: Packet size in bytes, or 0 if unavailable.
    """
    return len(packet)


def analyse_pcap(pcap_path):
    """
    Read and analyse a PCAP file, extracting metadata from each packet.

    Args:
        pcap_path (str): Absolute or relative path to the .pcap file.

    Returns:
        list[dict]: A list of dictionaries, each containing extracted fields
                    for one packet. Returns an empty list if the file
                    cannot be read or is empty.
    """
    packets_info = []

    # Validate that the file exists before attempting to read
    try:
        packets = rdpcap(pcap_path)
    except FileNotFoundError:
        print(f"[ERROR] File not found: {pcap_path}")
        return packets_info
    except Exception as e:
        print(f"[ERROR] Could not read PCAP file: {e}")
        return packets_info

    # Process each packet
    for idx, packet in enumerate(packets, start=1):
        src_ip, dst_ip = get_ip_addresses(packet)
        protocol = get_protocol_name(packet)
        src_port, dst_port = get_ports(packet)
        size = get_packet_size(packet)

        packet_info = {
            "packet_number": idx,
            "timestamp": getattr(packet, "time", "N/A"),
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "protocol": protocol,
            "source_port": src_port,
            "destination_port": dst_port,
            "size_bytes": size,
        }
        packets_info.append(packet_info)

    return packets_info


def print_summary(packets_info):
    """
    Print a concise summary of the PCAP analysis results.

    Counts packets by protocol and reports total numbers.

    Args:
        packets_info (list[dict]): The output from analyse_pcap().
    """
    total = len(packets_info)
    tcp_count = sum(1 for p in packets_info if p["protocol"] == "TCP")
    udp_count = sum(1 for p in packets_info if p["protocol"] == "UDP")
    icmp_count = sum(1 for p in packets_info if p["protocol"] == "ICMP")
    other_count = total - tcp_count - udp_count - icmp_count

    print("\n=== PCAP Analysis Summary ===")
    print(f"Total packets: {total}")
    print(f"TCP packets:   {tcp_count}")
    print(f"UDP packets:   {udp_count}")
    print(f"ICMP packets:  {icmp_count}")
    print(f"Other packets: {other_count}")
    print("=============================\n")


def print_packet_details(packets_info):
    """
    Print human-readable details for each packet in the analysis.

    Useful for debugging or quick inspection.

    Args:
        packets_info (list[dict]): The output from analyse_pcap().
    """
    print("\n=== Packet Details ===")
    for p in packets_info:
        print(
            f"Packet {p['packet_number']} | "
            f"Time: {p['timestamp']} | "
            f"IP {p['source_ip']} -> {p['destination_ip']} | "
            f"{p['protocol']} | "
            f"Ports: {p['source_port']} -> {p['destination_port']} | "
            f"Size: {p['size_bytes']} bytes"
        )
    print("=====================\n")


def main():
    """
    Main entry point for the PCAP analyser.

    Expects a single command-line argument: the path to a .pcap file.
    Performs analysis and prints a summary plus per-packet details.
    """
    if len(sys.argv) < 2:
        print("Usage: python src/packet_analyzer.py <path_to_pcap_file>")
        sys.exit(1)

    pcap_path = sys.argv[1]

    # Run the analysis
    packets_info = analyse_pcap(pcap_path)

    if not packets_info:
        print_summary(packets_info)
        print("No packets analysed. Exiting.")
        return

    # Output results
    print_summary(packets_info)
    print_packet_details(packets_info)


if __name__ == "__main__":
    main()