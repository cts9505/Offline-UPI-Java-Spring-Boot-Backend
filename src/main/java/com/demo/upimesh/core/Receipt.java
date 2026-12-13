package com.demo.upimesh.core;

import java.io.Serializable;

/** Signed final result. Empty values are "" so the JSON matches the signed text. */
public record Receipt(String packetId, String packetHash, String outcome, String reason,
                      String transactionId, String settledAt, String serverSignature)
        implements Serializable {

    public static String signedText(String packetId, String packetHash, String outcome,
                                    String reason, String transactionId, String settledAt) {
        return String.join("|", "v1", packetId, packetHash, outcome, reason, transactionId, settledAt);
    }
}
