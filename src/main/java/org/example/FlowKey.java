package org.example;

import java.util.Objects;

public class FlowKey {
    private final String ipA;
    private final String ipB;
    private final int portA;
    private final int portB;

    public FlowKey(String srcIp, String dstIp, int srcPort, int dstPort) {
        // We sort the IPs and Ports so (A->B) and (B->A) result in the SAME key
        if (srcIp.compareTo(dstIp) < 0) {
            this.ipA = srcIp; this.ipB = dstIp;
            this.portA = srcPort; this.portB = dstPort;
        } else {
            this.ipA = dstIp; this.ipB = srcIp;
            this.portA = dstPort; this.portB = srcPort;
        }
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        FlowKey flowKey = (FlowKey) o;
        return portA == flowKey.portA && portB == flowKey.portB &&
                ipA.equals(flowKey.ipA) && ipB.equals(flowKey.ipB);
    }

    @Override
    public int hashCode() {
        return Objects.hash(ipA, ipB, portA, portB);
    }
}