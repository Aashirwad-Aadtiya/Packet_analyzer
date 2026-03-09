package org.example;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;


public class TrafficStats {
    private final Map<FlowKey, String> flowToDomain = new ConcurrentHashMap<>();
    private final Map<String, Long> domainByteCount = new ConcurrentHashMap<>();
    private final Map<String, Integer> domainHitCount = new ConcurrentHashMap<>();
    private final Map<String, Long> domainStartTime = new ConcurrentHashMap<>();
    private final Map<String, String> ipPhonebook = new ConcurrentHashMap<>();

    private long unknownBytes = 0;

    public Boolean isFlowKnown(FlowKey flow){
        return flowToDomain.containsKey(flow);
    }
    public void addStats(FlowKey flow,String domain, int bytes){
        if (!flowToDomain.containsKey(flow)) {
            domainHitCount.merge(domain, 1, Integer::sum);
            domainStartTime.putIfAbsent(domain, System.currentTimeMillis());
        }
        flowToDomain.put(flow, domain);
        domainByteCount.merge(domain, (long) bytes, Long::sum);
    }
    public void addProgress(FlowKey  flow, int bytes){
        String domain = flowToDomain.get(flow);
        if(domain !=null){
            domainByteCount.merge(domain, (long) bytes, Long::sum);
        }else {
            unknownBytes += bytes; // Track how much we are missing!
        }
    }
    public void printSummary() {
        System.out.println("\n--- 📊 SESSION TRAFFIC SUMMARY ---");
        System.out.printf("%-35s | %-6s | %-12s\n", "Domain", "Hits", "Data Usage");
        System.out.println("------------------------------------------------------------------");

        domainHitCount.entrySet().stream()
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
                .forEach(entry -> {
                    String domain = entry.getKey();
                    int hits = entry.getValue();
                    long bytes = domainByteCount.getOrDefault(domain, 0L);

                    long startTime = domainStartTime.getOrDefault(domain, System.currentTimeMillis());
                    long durationSeconds = (System.currentTimeMillis() - startTime) / 1000;
                    if (durationSeconds == 0) durationSeconds = 1; // Prevent division by zero

                    // Convert bytes to a readable format (KB or MB)
                    String readableSize;
                    if (bytes >= 1024 * 1024) {
                        readableSize = String.format("%.2f MB", bytes / (1024.0 * 1024.0));
                    } else {
                        readableSize = String.format("%.2f KB", bytes / 1024.0);
                    }
                    double speedKbs = (bytes / 1024.0) / durationSeconds;
                    System.out.printf("%-35s | %-6d | %-12s | %.2f KB/s\n", domain, hits, readableSize, speedKbs);
                });
        System.out.println("Unknown/Unlabeled Traffic: " + (unknownBytes / (1024.0 * 1024.0)) + " MB");
        System.out.println("------------------------------------------------------------------\n");
    }
    public void removeFlow(FlowKey flow) {
        flowToDomain.remove(flow);
    }
    public void saveToCSV(String filename) {
        try (PrintWriter writer = new PrintWriter(new FileWriter(filename))) {
            writer.println("Domain,Hits,TotalBytes"); // Header
            domainHitCount.forEach((domain, hits) -> {
                long bytes = domainByteCount.getOrDefault(domain, 0L);
                writer.println(domain + "," + hits + "," + bytes);
            });
            System.out.println("✅ Data saved to " + filename);
        } catch (IOException e) {
            System.err.println("❌ Failed to save CSV: " + e.getMessage());
        }
    }

    public void mapIpToDomain(String ip, String domain){
        if(domain.endsWith(".")) domain = domain.substring(0,domain.length() - 1);
        ipPhonebook.put(ip,domain);
    }
    public String getDomainByIp(String ip){
        return ipPhonebook.get(ip);
    }

    public void bulkUpdate(Map<String, Long> localData) {
        localData.forEach((domain, bytes) -> {
            domainByteCount.merge(domain, bytes, Long::sum);
        });
    }

    public void registerFlow(FlowKey flow, String domain) {
        if (!flowToDomain.containsKey(flow)) {
            flowToDomain.put(flow, domain);
            domainHitCount.merge(domain, 1, Integer::sum);
            domainStartTime.putIfAbsent(domain, System.currentTimeMillis());

            System.out.println(" >>> WEBSITE VISITED: " + domain);
        }
    }

    public String getDomainForFlow(FlowKey flow) {
        return flowToDomain.get(flow);
    }

}
