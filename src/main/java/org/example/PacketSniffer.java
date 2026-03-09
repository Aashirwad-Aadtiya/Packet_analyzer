package org.example;

import org.pcap4j.core.BpfProgram;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.packet.*;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.packet.DnsPacket;
import org.pcap4j.packet.DnsResourceRecord;
import org.pcap4j.packet.DnsRDataA;
import org.pcap4j.packet.DnsRDataAaaa;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;

public class PacketSniffer {
    private final TrafficStats stats;

    private final LinkedBlockingQueue<Packet> packetQueue = new LinkedBlockingQueue<>(200000);
    private final ExecutorService workerPool = Executors.newFixedThreadPool(8);
    public PacketSniffer(TrafficStats stats) {
        this.stats = stats;
        startWorkerThreads();
    }

    public void startWorkerThreads(){
        for (int i = 0; i < Runtime.getRuntime().availableProcessors(); i++) {
            workerPool.execute(() -> {
                while (!Thread.currentThread().isInterrupted()) {
                    try {
                        Packet packet = packetQueue.take();
                        processPacket(packet);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            });
        }
    }
    private void handleUdp(Packet packet, IpV4Packet ipV4, UdpPacket udp) {
        FlowKey currentFlow = new FlowKey(
                ipV4.getHeader().getSrcAddr().getHostAddress(),
                ipV4.getHeader().getDstAddr().getHostAddress(),
                udp.getHeader().getSrcPort().valueAsInt(),
                udp.getHeader().getDstPort().valueAsInt()
        );
        if (stats.isFlowKnown(currentFlow)){
            stats.addProgress(currentFlow, packet.length());
        }

        int dstPort = udp.getHeader().getDstPort().valueAsInt();
        int srcPort = udp.getHeader().getSrcPort().valueAsInt();

        if (dstPort == 443 || srcPort == 443) {
            stats.addStats(currentFlow, "QUIC/YouTube Traffic", packet.length());
            String domain = stats.getDomainByIp(ipV4.getHeader().getDstAddr().getHostAddress());
            if (domain == null) {
                domain = "High-Speed Video (QUIC)";
                stats.addStats(currentFlow, domain, packet.length());
            }
        } else {
            stats.addProgress(currentFlow, packet.length());
        }
    }



    public void processPacket(Packet packet) {
        IpV4Packet ipV4 = packet.get(IpV4Packet.class);
        DnsPacket dnsPacket = packet.get(DnsPacket.class);
        if(dnsPacket != null){
            handleDns(dnsPacket);
        }

        if (ipV4 == null) {
            // You could add IPv6 support here later!
            return;
        }
        TcpPacket tcp = packet.get(TcpPacket.class);
        UdpPacket udp = packet.get(UdpPacket.class);

        if (ipV4 != null && tcp != null) {
            // 1. Create the unique "ID" for this specific conversation (FlowKey)
            FlowKey currentFlow = new FlowKey(
                    ipV4.getHeader().getSrcAddr().getHostAddress(),
                    ipV4.getHeader().getDstAddr().getHostAddress(),
                    tcp.getHeader().getSrcPort().valueAsInt(),
                    tcp.getHeader().getDstPort().valueAsInt()
            );

            if (tcp.getHeader().getFin() || tcp.getHeader().getRst()) {
                stats.removeFlow(currentFlow);
                return;
            }

            byte[] payload = (tcp.getPayload() != null) ? tcp.getPayload().getRawData() : null;

            // 2. If it's a Handshake (0x16), we identify the website
            if (payload != null && payload.length > 0 && payload[0] == 0x16) {
                String domain = SniParser.extractSNI(payload);
                if(domain == null){
                    domain = stats.getDomainByIp(ipV4.getHeader().getDstAddr().getHostAddress());
                }
                if (domain != null) {
                    // Link this FlowKey to this Domain in our stats
                    stats.addStats(currentFlow, domain, packet.length());
                    System.out.println(" >>> WEBSITE VISITED: " + domain);
                    return;
                }
            }

            // 3. If it's NOT a handshake, check if we already identified this flow earlier
            // This adds the bytes of the encrypted data to the correct website total
            stats.addProgress(currentFlow, packet.length());
        }
        else if (udp != null) {
            handleUdp(packet, ipV4, udp);
        }
    }



    public void startSniffing(PcapNetworkInterface nif){
        int snapshotLength = 65536;
        int timeout = 10;
        try(PcapHandle handle = nif.openLive(snapshotLength, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, timeout)){
            handle.setFilter("ip", BpfProgram.BpfCompileMode.OPTIMIZE);
            System.out.println("Listening on: " + nif.getDescription());
            while(handle.isOpen()){
                Packet packet = handle.getNextPacket();
                if (packet == null) {
                    continue; // Skip this loop and wait for the next packet
                }
                TcpPacket tcpPacket = packet.get(TcpPacket.class);

                if(packet != null){
//                    IpV4Packet ipV4Packet = packet.get(IpV4Packet.class);
//                    if (ipV4Packet != null){
//                        String scrIP = ipV4Packet.getHeader().getSrcAddr().getHostAddress();
//                        String dstIp = ipV4Packet.getHeader().getDstAddr().getHostAddress();
//
//                        System.out.println("[IP]" + scrIP + "->" + dstIp);
//
//                    } else {
//                        System.out.println("Non-IPv4 packet captured.");
//                    }
                    packetQueue.offer(packet);
                }
            }
        }catch(Exception e){
            System.err.println("Error: Make sure you are running as Administrator/Sudo");
            e.printStackTrace();
        }

    }

    private void handleDns(DnsPacket dnsPacket){
        if(!dnsPacket.getHeader().isResponse()) return;

        for (DnsResourceRecord answer : dnsPacket.getHeader().getAnswers()) {
            String domain = answer.getName().toString();

            if (domain.contains("pointer")) {
                if (!dnsPacket.getHeader().getQuestions().isEmpty()) {
                    domain = dnsPacket.getHeader().getQuestions().get(0).getQName().toString();
                }
            }


            // Remove trailing dot (e.g., "google.com." -> "google.com")
            if (domain.endsWith(".")) {
                domain = domain.substring(0, domain.length() - 1);
            }

            // Use getRData() instead of getData()
            Object rData = answer.getRData();

            if (rData instanceof DnsRDataA) {
                String ip = ((DnsRDataA) rData).getAddress().getHostAddress();
                stats.mapIpToDomain(ip, domain);
                // System.out.println(" [DNS CACHE] " + ip + " -> " + domain);
            } else if (rData instanceof DnsRDataAaaa) {
                String ip = ((DnsRDataAaaa) rData).getAddress().getHostAddress();
                stats.mapIpToDomain(ip, domain);
            }
        }
    }
}
