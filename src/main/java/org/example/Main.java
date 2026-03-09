package org.example;

import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;

import java.util.List;

public class Main {
    public static void main(String[] args) {
        try {
            // This command asks the OS for all available network cards
            List<PcapNetworkInterface> allDevs = Pcaps.findAllDevs();

            if (allDevs == null || allDevs.isEmpty()) {
                System.out.println("No interfaces found. Did you install Npcap/libpcap?");
                return;
            }

//            System.out.println("Found " + allDevs.size() + " devices:");
//            for (PcapNetworkInterface nif : allDevs) {
//                System.out.println("-> " + nif.getName() + " (" + nif.getDescription() + ")");
//            }
            PcapNetworkInterface device = allDevs.stream()
                    .filter(nif -> nif.getDescription().contains("Wireless") || nif.getDescription().contains("Ethernet"))
                    .findFirst()
                    .orElse(allDevs.get(0));

            TrafficStats stats = new TrafficStats();

            PacketSniffer sniffer = new PacketSniffer(stats);
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                stats.printSummary();
                System.out.println("Scanner closed successfully.");
                stats.saveToCSV("session_report.csv");
            }));
            sniffer.startSniffing(device);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}