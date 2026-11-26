"""
Network Flow Feature Extraction for Hybrid NIDS.

Groups individual packets from PCAP files into bidirectional network flows
and computes flow-level features for subsequent rule-based or ML-based detection.

Features extracted per flow:
  - Source/destination IP and ports
  - Protocol (TCP/UDP/ICMP)
  - Flow duration, start/end times
  - Packet/byte counts, forward/backward split
  - Average packet size, packet rate, byte rate

Design Highlights
-----------------
- Bidirectional flow grouping: A→B and B→A traffic share the same flow key.
- Direction preservation: the first packet seen defines the "forward" direction.
- Inactivity timeout: idle flows are closed after a configurable period.
- Zero-safe rates: packet_rate and byte_rate return 0 when duration is 0.
- Out-of-order timestamps: min/max used, no assumption of monotonic arrival.
- Modular: reuses extraction helpers from src.packet_analyzer.
- Graceful handling of empty PCAP files and missing dependencies.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP, ARP

from src.packet_analyzer import get_ip_addresses, get_ports, get_protocol_name, get_packet_size


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class FlowFeatures:
    """Dataclass holding computed features for a single network flow."""

    src_ip: Optional[str]
    dst_ip: Optional[str]
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str

    # Timestamps (seconds since epoch, as provided by Scapy)
    start_time: float = field(default=0.0)
    end_time: float = field(default=0.0)
    duration: float = field(default=0.0)

    # Packet/byte counts
    total_packets: int = field(default=0)
    total_bytes: int = field(default=0)
    forward_packets: int = field(default=0)
    backward_packets: int = field(default=0)

    # Derived rates (set by finalise_flow)
    average_packet_size: float = field(default=0.0)
    packet_rate: float = field(default=0.0)
    byte_rate: float = field(default=0.0)


# ---------------------------------------------------------------------------
# Flow identification – bidirectional canonical key
# ---------------------------------------------------------------------------

def _make_canonical_key(
    src_ip: Optional[str],
    dst_ip: Optional[str],
    src_port: Optional[int],
    dst_port: Optional[int],
    protocol: str,
) -> Tuple:
    """
    Create a direction-agnostic flow key.

    The key is built from the two endpoint tuples (ip, port), sorted
    lexicographically.  This ensures that A→B and B→A produce identical keys.

    If any address/port is None (e.g. ICMP, ARP), the sort still works
    because None compares consistently in Python 3.
    """
    endpoint1 = (src_ip, src_port)
    endpoint2 = (dst_ip, dst_port)
    key = tuple(sorted([endpoint1, endpoint2]))
    return key + (protocol,)


# ---------------------------------------------------------------------------
# Protocol & IP handling helpers
# ---------------------------------------------------------------------------

def _is_ip_packet(packet) -> bool:
    """Return True if the packet contains an IPv4 or IPv6 layer."""
    return IP in packet or IPv6 in packet


def _is_non_ip_packet(packet) -> bool:
    """Return True if the packet is known to lack an IP layer (e.g. ARP)."""
    return ARP in packet


# ---------------------------------------------------------------------------
# Per-packet metadata extraction (reuses packet_analyzer helpers)
# ---------------------------------------------------------------------------

def _extract_packet_info(packet) -> Optional[dict]:
    """
    Extract the minimal metadata needed for flow grouping.

    Returns None for non-IP packets (ARP etc.) so the caller can
    decide whether to group them into a separate "non-IP" bucket.

    Fields returned:
      - src_ip, dst_ip
      - src_port, dst_port
      - protocol
      - timestamp
      - size_bytes
    """
    if _is_non_ip_packet(packet):
        return None

    src_ip, dst_ip = get_ip_addresses(packet)
    protocol = get_protocol_name(packet)
    src_port, dst_port = get_ports(packet)
    timestamp = getattr(packet, "time", 0.0)
    size_bytes = get_packet_size(packet)

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "timestamp": timestamp,
        "size_bytes": size_bytes,
    }


# ---------------------------------------------------------------------------
# Flow bucket management
# ---------------------------------------------------------------------------

def _flow_key_from_info(info: dict) -> Tuple:
    """Derive the canonical flow key from a packet-info dict."""
    return _make_canonical_key(
        info["src_ip"],
        info["dst_ip"],
        info["src_port"],
        info["dst_port"],
        info["protocol"],
    )


def _update_flow(
    flow: FlowFeatures,
    info: dict,
) -> None:
    """
    Update a FlowFeatures instance with a new packet.

    Handles:
    - Timestamp extremes (out-of-order safe)
    - Packet/byte accumulation
    - Forward/backward direction tracking (first packet defines forward)
    - Average packet size
    """
    # --- Initialise timestamps on first packet ---
    if flow.total_packets == 0:
        flow.start_time = info["timestamp"]
        flow.end_time = info["timestamp"]

    # --- Update extremes (handles out-of-order timestamps) ---
    if info["timestamp"] < flow.start_time:
        flow.start_time = info["timestamp"]
    if info["timestamp"] > flow.end_time:
        flow.end_time = info["timestamp"]

    # --- Accumulate counts & bytes ---
    flow.total_packets += 1
    flow.total_bytes += info["size_bytes"]

    # --- Determine forward / backward ---
    # First packet defines the forward direction (src_ip, src_port) as the forward endpoint
    if flow.total_packets == 1:
        # Mark the forward endpoint on the flow object as a dynamic attribute
        flow._forward_endpoint = (info["src_ip"], info["src_port"])  # type: ignore[attr-defined]
        flow.forward_packets = 1
        flow.backward_packets = 0
    else:
        # Subsequent packets: compare (src_ip, src_port) to the first packet's endpoint
        if (info["src_ip"], info["src_port"]) == flow._forward_endpoint:  # type: ignore[attr-defined]
            flow.forward_packets += 1
        else:
            flow.backward_packets += 1

    # --- Compute average packet size ---
    if flow.total_packets > 0:
        flow.average_packet_size = flow.total_bytes / flow.total_packets
    else:
        flow.average_packet_size = 0.0


def _finalise_flow(flow: FlowFeatures, final_time: float) -> FlowFeatures:
    """
    Compute duration, rates, and finalise a flow's features.

    Parameters
    ----------
    flow : FlowFeatures
        The flow object that has been accumulated.
    final_time : float
        The maximum timestamp seen across all processed packets (or 0.0 if none).
    """
    flow.end_time = final_time
    flow.duration = max(0.0, flow.end_time - flow.start_time)

    # Average packet size (safe when count is 0)
    if flow.total_packets > 0:
        flow.average_packet_size = flow.total_bytes / flow.total_packets
    else:
        flow.average_packet_size = 0.0

    # Packet and byte rates – zero when duration is zero
    if flow.duration > 0:
        flow.packet_rate = flow.total_packets / flow.duration
        flow.byte_rate = flow.total_bytes / flow.duration
    else:
        flow.packet_rate = 0.0
        flow.byte_rate = 0.0

    # Clean up internal marker
    if hasattr(flow, "_forward_endpoint"):
        del flow._forward_endpoint

    return flow


# ---------------------------------------------------------------------------
# Public API – high-level flow extraction
# ---------------------------------------------------------------------------

def extract_flows_from_pcap(
    pcap_path: str,
    inactivity_timeout: float = 120.0,
) -> List[FlowFeatures]:
    """
    Read a PCAP file and return a list of FlowFeatures, one per flow.

    Parameters
    ----------
    pcap_path : str
        Path to the .pcap file to analyse.
    inactivity_timeout : float, optional
        Seconds of idle time after which a flow is considered closed and
        a new flow is started for matching traffic.  Default 120.

    Returns
    -------
    List[FlowFeatures]
        Flow records, each containing the features defined in the
        FlowFeatures dataclass.  Flows are ordered by first appearance.
    """
    try:
        packets = rdpcap(pcap_path)
    except Exception:
        # Empty file, corrupt file, or path that rdpcap cannot read
        return []

    # Sort packets chronologically by Scapy timestamp for consistent offline processing
    packets.sort(key=lambda p: getattr(p, "time", 0.0))

    # Dictionary: canonical_key -> FlowFeatures
    flow_buckets: Dict[Tuple, FlowFeatures] = {}

    # Track per-flow "last timestamp" for timeout logic
    flow_last_time: Dict[Tuple, float] = {}

    # Global max timestamp (for finalising duration)
    global_max_timestamp = 0.0

    for pkt in packets:
        info = _extract_packet_info(pkt)
        if info is None:
            # Non-IP packet (ARP etc.) – skip IP flow grouping.
            # We still update the global max timestamp if available.
            ts = getattr(pkt, "time", 0.0)
            if ts > global_max_timestamp:
                global_max_timestamp = ts
            continue

        # Update global max timestamp
        if info["timestamp"] > global_max_timestamp:
            global_max_timestamp = info["timestamp"]

        key = _flow_key_from_info(info)

        # --- Timeout check ---
        last_time = flow_last_time.get(key)
        if last_time is not None and (info["timestamp"] - last_time) > inactivity_timeout:
            # Flow has been idle beyond the timeout; remove it.
            # The current packet will start a new flow bucket.
            flow_buckets.pop(key, None)
            flow_last_time.pop(key, None)

        # --- Get or create flow bucket ---
        if key not in flow_buckets:
            # New flow – initialise with the packet's info
            flow = FlowFeatures(
                src_ip=info["src_ip"],
                dst_ip=info["dst_ip"],
                src_port=info["src_port"],
                dst_port=info["dst_port"],
                protocol=info["protocol"],
            )
            # Mark the forward endpoint (src_ip, src_port) for bidirectional grouping
            flow._forward_endpoint = info["src_ip"], info["src_port"]  # type: ignore[attr-defined]
            flow_buckets[key] = flow
            flow_last_time[key] = info["timestamp"]
        else:
            flow = flow_buckets[key]

        # --- Accumulate packet into flow ---
        _update_flow(flow, info)

        # --- Update last-seen timestamp for this flow ---
        flow_last_time[key] = info["timestamp"]

    # --- Finalise all remaining flows ---
    result = []
    for key, flow in flow_buckets.items():
        _finalise_flow(flow, global_max_timestamp)
        result.append(flow)

    # Sort result for deterministic output (by start_time)
    result.sort(key=lambda f: f.start_time)
    return result


# ---------------------------------------------------------------------------
# Utility: human-readable summary
# ---------------------------------------------------------------------------

def summarise_flows(flows: List[FlowFeatures]) -> str:
    """
    Produce a compact text summary of a list of FlowFeatures.

    Mimics the style of print_summary() from src.packet_analyzer
    so the two modules speak a consistent language.
    """
    if not flows:
        return "No flows extracted."

    lines = [
        f"Total flows: {len(flows)}",
        "",
    ]
    for f in flows:
        lines.append(
            f"Flow {f.src_ip}:{f.src_port} -> {f.dst_ip}:{f.dst_port} "
            f"({f.protocol}) "
            f"pkts={f.total_packets} bytes={f.total_bytes} "
            f"dur={f.duration:.2f}s rate={f.packet_rate:.2f}pkts/s byte={f.byte_rate:.2f}B/s "
            f"fwd={f.forward_packets} bkw={f.backward_packets} "
            f"avg_size={f.average_packet_size:.1f}"
        )
    lines.append("")
    return "\n".join(lines)