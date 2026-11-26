package com.legalvault.model;

import com.legalvault.crypto.Bytes;

import java.util.Arrays;
import java.util.List;

/** 一条检索命中（客户端解密后才得到）。服务端始终只返回密文。 */
public record SearchHit(byte[] docId, String title, String caseNo, List<String> parties,
                        String cause, int version) {
    public String docIdHex() {
        return Bytes.hex(docId);
    }

    public boolean sameDocAs(SearchHit o) {
        return o != null && Arrays.equals(docId, o.docId);
    }
}
