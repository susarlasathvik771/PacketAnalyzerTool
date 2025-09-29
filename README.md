# Packet Analyzer

A lightweight, Python-based packet analyzer for real-time network monitoring, packet inspection, and traffic analysis. This tool captures, parses, and displays network packets with protocol-specific information, statistics, and alerts for anomalous activity.

---

**Features**
- Real-time packet capture
- Protocol analysis (TCP, UDP, ICMP)
- Packet filtering by protocol, IP address, or port
- Statistical analysis (packet counts, protocol distribution)
- Alert generation for suspicious or anomalous traffic
- Export captured data in CSV format
- User-friendly GUI using Tkinter

**Requirements**
pip install scapy psutil pyqt5 matplotlib
(Run as Admin to ensure proper packet capture) 
paste the code in IDE or VSC and run the file


**Warning**
High Traffic Load: The analyzer may experience lag or delayed updates when monitoring networks with very high traffic due to memory and processing limitations.

Permissions Required: Full packet capture requires running the application as Administrator (Windows) or root (Linux/macOS). Without elevated privileges, some packets may be missed.

Protocol Limitations: Currently, the tool primarily supports TCP, UDP, and ICMP packets. Less common protocols may not be fully decoded.

GUI Performance: The PyQt5 GUI may become slow if a very large number of packets are captured simultaneously.

Single Machine Scope: The analyzer monitors traffic only on the local machine or its network segment; it cannot natively capture traffic from multiple remote devices.

Export Limitations: Exporting very large packet datasets to CSV may take time and consume significant disk space.
