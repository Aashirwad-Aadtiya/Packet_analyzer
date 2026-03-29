
# PacketAnalyzer: Real-Time Network DPI Engine

(https://www.java.com/)
(https://maven.apache.org/)
(https://opensource.org/licenses/MIT)

A high-performance Java-based network analysis tool designed for Deep Packet Inspection (DPI) and traffic monitoring. 
This engine captures live traffic, decodes multi-layer protocols, and generates structured analytical reports for network security auditing.

#Core Features

  **Live Traffic Capture:** Hooks into network interfaces to capture packets in real-time.
  **Protocol Decoding:** Support for Ethernet, IPv4, IPv6, TCP, UDP, and ICMP layers.
  **Deep Packet Inspection (DPI):** Analyzes payload contents to identify application-layer patterns.
  **Session Reporting:** Automatically aggregates flow data and exports session summaries to `session_report.csv` for forensic analysis.
  **Concurrency Optimized:** Designed to handle high-throughput traffic without dropping packets.

## 🛠️ Tech Stack & Architecture

  **Language:** Java 17+
  **Build System:** Maven
  **Core Libraries:** Pcap4j / JNetPcap (for native link-layer access)
  **Data Export:** Structured CSV for integration with SIEM or data visualization tools (like PowerBI/Tableau).

The project follows a modular architecture:

  **`Capture Engine`**: Manages interface selection and raw packet streaming.
  **`Decoder`**: Dissects byte-level data into human-readable objects.
  **`Analyzer`**: Computes metrics like packet frequency and bandwidth usage.

## 📦 Installation & Setup

### Prerequisites

   Java Development Kit (JDK) 17 or higher.
   Apache Maven.
   **libpcap** (Linux/macOS) or **WinPcap/Npcap** (Windows) must be installed on your system.

### Steps

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/Aashirwad-Aadtiya/Packet_analyzer.git
    cd Packet_analyzer
    ```
2.  **Build the project:**
    ```bash
    mvn clean install
    ```
3.  **Run with Root/Admin privileges (required for packet capture):**
    ```bash
    sudo java -jar target/Packet_analyzer-1.0-SNAPSHOT.jar
    ```

## 📊 Sample Output: `session_report.csv`

| Timestamp | Source IP | Dest IP | Protocol | Length | Info |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 11:01:22 | 192.168.1.5 | 8.8.8.8 | TCP | 64 | [SYN] Seq=0 Win=64240 |
| 11:01:23 | 8.8.8.8 | 192.168.1.5 | TCP | 60 | [SYN, ACK] Seq=0 Ack=1 |

## 🏗️ Future Roadmap

  - [ ] **Protocol Support:** Add HTTP/HTTPS header parsing and DNS query tracking.
  - [ ] **Visual Dashboard:** Implement a JavaFX-based real-time traffic graph.
  - [ ] **Anomaly Detection:** Integrate a Machine Learning model to detect potential DDoS or Port Scanning activity.

## 🤝 Contributing

Contributions are welcome\! If you're interested in improving the decoding engine or adding new protocol support, feel free to fork the repo and submit a PR.

-----

**Author:** [Aashirwad Aadtiya](https://www.google.com/search?q=https://github.com/Aashirwad-Aadtiya)  
*Specializing in Network Security and High-Performance Backend Systems.*
