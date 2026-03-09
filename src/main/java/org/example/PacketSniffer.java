package org.example;

import org.pcap4j.core.BpfProgram;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.packet.*;
import org.pcap4j.packet.DnsRDataA;
import org.pcap4j.packet.DnsRDataAaaa;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;

public class PacketSniffer {
    private final TrafficStats stats;
    private final LinkedBlockingQueue<Packet> packetQueue = new LinkedBlockingQueue<>(200000);
    private final ExecutorService workerPool = Executors.newFixedThreadPool(Runtime.getRuntime().availableProcessors());

    public PacketSniffer(TrafficStats stats) {
        this.stats = stats;
        startWorkerThreads();
    }

    public void startWorkerThreads() {
        for (int i = 0; i < Runtime.getRuntime().availableProcessors(); i++) {
            workerPool.execute(() -> {
                // Thread-Local Cache: Extremely fast, no locking required
                Map<String, Long> localByteCache = new HashMap<>();
                long lastFlushTime = System.currentTimeMillis();

                while (!Thread.currentThread().isInterrupted()) {
                    try {
                        Packet packet = packetQueue.take(); // Pauses thread when idle
                        String domain = identifyDomain(packet);

                        if (domain != null) {
                            localByteCache.merge(domain, (long) packet.length(), Long::sum);
                        }
                        if (domain == null) {
                            domain = "Unidentified Traffic (Check DNS/SNI)";
                        }

                        // Flush local cache to global stats every 1000ms
                        if (System.currentTimeMillis() - lastFlushTime > 1000) {
                            if (!localByteCache.isEmpty()) {
                                stats.bulkUpdate(localByteCache);
                                localByteCache.clear();
                            }
                            lastFlushTime = System.currentTimeMillis();
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            });
        }
    }

    private String identifyDomain(Packet packet) {
        IpV4Packet ipV4 = packet.get(IpV4Packet.class);
        if (ipV4 == null) return null;

        // 1. Check DNS First
        DnsPacket dnsPacket = packet.get(DnsPacket.class);
        if (dnsPacket != null) {
            return handleDns(dnsPacket); // Now we use the return value!
        }

        // 2. Setup standard identifiers
        TcpPacket tcp = packet.get(TcpPacket.class);
        UdpPacket udp = packet.get(UdpPacket.class);
        String srcIp = ipV4.getHeader().getSrcAddr().getHostAddress();
        String dstIp = ipV4.getHeader().getDstAddr().getHostAddress();

        int sPort = (tcp != null) ? tcp.getHeader().getSrcPort().valueAsInt() : (udp != null ? udp.getHeader().getSrcPort().valueAsInt() : -1);
        int dPort = (tcp != null) ? tcp.getHeader().getDstPort().valueAsInt() : (udp != null ? udp.getHeader().getDstPort().valueAsInt() : -1);

        FlowKey flow = new FlowKey(srcIp, dstIp, sPort, dPort);

        // 3. Waterfall Logic
        String domain = stats.getDomainForFlow(flow);

        if (domain == null && tcp != null && (dPort == 443 || sPort == 443)) {
            byte[] payload = (tcp.getPayload() != null) ? tcp.getPayload().getRawData() : null;
            if (payload != null && payload.length > 43 && payload[0] == 0x16) {
                domain = SniParser.extractSNI(payload);
                if (domain != null) stats.registerFlow(flow, domain);
            }
        }

        if (domain == null) {
            domain = stats.getDomainByIp(dstIp);
            if (domain == null) domain = stats.getDomainByIp(srcIp);
            if (domain != null) stats.registerFlow(flow, domain);
        }

        // 4. Final Fallback (The "Catch-All")
        if (domain == null && (dPort == 443 || sPort == 443)) {
            domain = "Encrypted Content (Port 443)";
        }

        return domain;
    }

    private void ahandleDns(DnsPacket dnsPacket) {
        if (!dnsPacket.getHeader().isResponse()) return;
        for (DnsResourceRecord answer : dnsPacket.getHeader().getAnswers()) {
            String domain = answer.getName().toString();
            if (domain.contains("pointer") && !dnsPacket.getHeader().getQuestions().isEmpty()) {
                domain = dnsPacket.getHeader().getQuestions().get(0).getQName().toString();
            }
            if (domain.endsWith(".")) domain = domain.substring(0, domain.length() - 1);

            Object rData = answer.getRData();
            if (rData instanceof DnsRDataA) {
                stats.mapIpToDomain(((DnsRDataA) rData).getAddress().getHostAddress(), domain);
            } else if (rData instanceof DnsRDataAaaa) {
                stats.mapIpToDomain(((DnsRDataAaaa) rData).getAddress().getHostAddress(), domain);
            }
        }
    }
    private String handleDns(DnsPacket dnsPacket) {
        if (!dnsPacket.getHeader().isResponse()) {
            // For requests, just return the name being asked for
            if (!dnsPacket.getHeader().getQuestions().isEmpty()) {
                return dnsPacket.getHeader().getQuestions().get(0).getQName().toString();
            }
            return null;
        }

        String lastDiscoveredDomain = null;
        for (DnsResourceRecord answer : dnsPacket.getHeader().getAnswers()) {
            String domain = answer.getName().toString();
            if (domain.contains("pointer") && !dnsPacket.getHeader().getQuestions().isEmpty()) {
                domain = dnsPacket.getHeader().getQuestions().get(0).getQName().toString();
            }
            if (domain.endsWith(".")) domain = domain.substring(0, domain.length() - 1);

            lastDiscoveredDomain = domain;

            Object rData = answer.getRData();
            if (rData instanceof DnsRDataA) {
                stats.mapIpToDomain(((DnsRDataA) rData).getAddress().getHostAddress(), domain);
            }
        }
        return lastDiscoveredDomain;
    }

    public void startSniffing(PcapNetworkInterface nif) {
        int snapshotLength = 65536; // Max size of a packet
        int timeout = 10;
        int bufferSize = 50 * 1024 * 1024;
        try {
            PcapHandle handle = new PcapHandle.Builder(nif.getName())
                    .snaplen(snapshotLength)
                    .promiscuousMode(PcapNetworkInterface.PromiscuousMode.PROMISCUOUS)
                    .timeoutMillis(timeout)
                    .bufferSize(bufferSize)
                    .build();
            handle.setFilter("ip", BpfProgram.BpfCompileMode.OPTIMIZE);
            System.out.println("Listening on: " + nif.getDescription());
            while (handle.isOpen()) {
                Packet packet = handle.getNextPacket();
                if (packet != null) {
                    packetQueue.offer(packet);
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}