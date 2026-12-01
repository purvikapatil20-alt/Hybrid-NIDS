"""SQLite database operations for the FastAPI backend."""

import sqlite3
import json
import os
import logging
from datetime import datetime
from typing import Optional, List, Dict, Any

logger = logging.getLogger(__name__)

# Path to the SQLite database file (sibling to the backend directory)
BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BACKEND_DIR, "backend.db")


def get_connection():
    """Get a database connection, creating tables if needed."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    init_db(conn)
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Initialize database tables if they don't exist."""
    cursor = conn.cursor()

    # Scans table
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            scan_id TEXT PRIMARY KEY,
            safe_filename TEXT NOT NULL,
            original_filename TEXT,
            uploaded_at TEXT NOT NULL,
            status TEXT NOT NULL,
            total_packets INTEGER NOT NULL DEFAULT 0,
            total_bytes INTEGER NOT NULL DEFAULT 0,
            duration REAL NOT NULL DEFAULT 0.0,
            alerts_count INTEGER NOT NULL DEFAULT 0,
            incidents_count INTEGER NOT NULL DEFAULT 0,
            error_message TEXT
        )
    """
    )

    # Alerts table
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            rule_id TEXT,
            detection_source TEXT NOT NULL,
            severity TEXT NOT NULL,
            corroboration TEXT NOT NULL,
            src_ip TEXT,
            dst_ip TEXT,
            dst_port INTEGER,
            protocol TEXT,
            window_start REAL NOT NULL DEFAULT 0.0,
            window_end REAL NOT NULL DEFAULT 0.0,
            duration REAL NOT NULL DEFAULT 0.0,
            observed_count INTEGER,
            evidence TEXT,
            ml_evidence TEXT,
            total_bytes INTEGER,
            total_packets INTEGER,
            average_packet_size REAL,
            explanation_json TEXT
        )
    """
    )

    # Incidents table
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            correlation_rules TEXT,
            time_window_start REAL NOT NULL DEFAULT 0.0,
            time_window_end REAL NOT NULL DEFAULT 0.0,
            duration REAL NOT NULL DEFAULT 0.0,
            incident_score REAL NOT NULL DEFAULT 0.0,
            incident_evidence TEXT,
            severity_summary TEXT,
            explanation_json TEXT
        )
    """
    )

    conn.commit()


def scan_exists(scan_id: str) -> bool:
    """Check if a scan ID exists in the database."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM scans WHERE scan_id = ?", (scan_id,))
        return cursor.fetchone() is not None
    finally:
        conn.close()


def alert_exists(alert_id: str, scan_id: str) -> bool:
    """Check if an alert ID exists for a given scan."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT 1 FROM alerts WHERE alert_id = ? AND scan_id = ?",
            (alert_id, scan_id),
        )
        return cursor.fetchone() is not None
    finally:
        conn.close()


def incident_exists(incident_id: str, scan_id: str) -> bool:
    """Check if an incident ID exists for a given scan."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT 1 FROM incidents WHERE incident_id = ? AND scan_id = ?",
            (incident_id, scan_id),
        )
        return cursor.fetchone() is not None
    finally:
        conn.close()


def insert_scan(
    scan_id: str,
    safe_filename: str,
    original_filename: str,
    status: str,
    total_packets: int = 0,
    total_bytes: int = 0,
    duration: float = 0.0,
    alerts_count: int = 0,
    incidents_count: int = 0,
    error_message: Optional[str] = None,
) -> None:
    """Insert a scan record."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        uploaded_at = datetime.utcnow().isoformat()
        cursor.execute(
            """
            INSERT OR REPLACE INTO scans
            (scan_id, safe_filename, original_filename, uploaded_at, status,
             total_packets, total_bytes, duration, alerts_count, incidents_count, error_message)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                safe_filename,
                original_filename,
                uploaded_at,
                status,
                total_packets,
                total_bytes,
                duration,
                alerts_count,
                incidents_count,
                error_message,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def update_scan_status(
    scan_id: str, status: str, alerts_count: int = 0, incidents_count: int = 0
) -> None:
    """Update a scan's status and counts."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE scans SET status = ?, alerts_count = ?, incidents_count = ?
            WHERE scan_id = ?
            """,
            (status, alerts_count, incidents_count, scan_id),
        )
        conn.commit()
    finally:
        conn.close()


def insert_alert(
    alert_id: str,
    scan_id: str,
    rule_id: Optional[str],
    detection_source: str,
    severity: str,
    corroboration: str,
    src_ip: Optional[str],
    dst_ip: Optional[str],
    dst_port: Optional[int],
    protocol: Optional[str],
    window_start: float,
    window_end: float,
    duration: float,
    observed_count: Optional[int],
    evidence: Optional[str],
    ml_evidence: Optional[str],
    total_bytes: Optional[int],
    total_packets: Optional[int],
    average_packet_size: Optional[float],
    explanation_json: Optional[str],
) -> None:
    """Insert an alert record."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO alerts
            (alert_id, scan_id, rule_id, detection_source, severity, corroboration,
             src_ip, dst_ip, dst_port, protocol, window_start, window_end, duration,
             observed_count, evidence, ml_evidence, total_bytes, total_packets,
             average_packet_size, explanation_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                scan_id,
                rule_id,
                detection_source,
                severity,
                corroboration,
                src_ip,
                dst_ip,
                dst_port,
                protocol,
                window_start,
                window_end,
                duration,
                observed_count,
                evidence,
                ml_evidence,
                total_bytes,
                total_packets,
                average_packet_size,
                explanation_json,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def insert_incident(
    incident_id: str,
    scan_id: str,
    correlation_rules: Optional[str],
    time_window_start: float,
    time_window_end: float,
    duration: float,
    incident_score: float,
    incident_evidence: Optional[str],
    severity_summary: Optional[str],
    explanation_json: Optional[str],
) -> None:
    """Insert an incident record."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO incidents
            (incident_id, scan_id, correlation_rules, time_window_start, time_window_end,
             duration, incident_score, incident_evidence, severity_summary, explanation_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                scan_id,
                correlation_rules,
                time_window_start,
                time_window_end,
                duration,
                incident_score,
                incident_evidence,
                severity_summary,
                explanation_json,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def get_scan(scan_id: str) -> Optional[Dict[str, Any]]:
    """Get a scan record by ID."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,))
        row = cursor.fetchone()
        if row is None:
            return None
        return {
            "scan_id": row[0],
            "safe_filename": row[1],
            "original_filename": row[2],
            "uploaded_at": row[3],
            "status": row[4],
            "total_packets": row[5],
            "total_bytes": row[6],
            "duration": row[7],
            "alerts_count": row[8],
            "incidents_count": row[9],
            "error_message": row[10],
        }
    finally:
        conn.close()


def get_alert(alert_id: str, scan_id: str) -> Optional[Dict[str, Any]]:
    """Get an alert record by ID and scan ID."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM alerts WHERE alert_id = ? AND scan_id = ?",
            (alert_id, scan_id),
        )
        row = cursor.fetchone()
        if row is None:
            return None
        return {
            "alert_id": row[0],
            "scan_id": row[1],
            "rule_id": row[2],
            "detection_source": row[3],
            "severity": row[4],
            "corroboration": row[5],
            "src_ip": row[6],
            "dst_ip": row[7],
            "dst_port": row[8],
            "protocol": row[9],
            "window_start": row[10],
            "window_end": row[11],
            "duration": row[12],
            "observed_count": row[13],
            "evidence": row[14],
            "ml_evidence": row[15],
            "total_bytes": row[16],
            "total_packets": row[17],
            "average_packet_size": row[18],
            "explanation_json": row[19],
        }
    finally:
        conn.close()


def get_incident(incident_id: str, scan_id: str) -> Optional[Dict[str, Any]]:
    """Get an incident record by ID and scan ID."""
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM incidents WHERE incident_id = ? AND scan_id = ?",
            (incident_id, scan_id),
        )
        row = cursor.fetchone()
        if row is None:
            return None
        # Column indices (using sqlite3.Row):
        # 0: incident_id, 1: scan_id, 2: correlation_rules,
        # 3: time_window_start, 4: time_window_end, 5: duration,
        # 6: incident_score, 7: incident_evidence, 8: severity_summary, 9: explanation_json
        return {
            "incident_id": row[0],
            "scan_id": row[1],
            "correlation_rules": row[2],
            "time_window_start": row[3],
            "time_window_end": row[4],
            "duration": row[5],
            "incident_score": float(row[6]) if row[6] is not None else 0.0,
            "incident_evidence": row[7],
            "severity_summary": row[8],
            "explanation_json": row[9],
        }
    finally:
        conn.close()