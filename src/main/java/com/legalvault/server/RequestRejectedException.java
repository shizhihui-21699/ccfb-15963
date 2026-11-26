package com.legalvault.server;

/** 请求被服务端拒绝：签名无效、权限不足、nonce 重放、成员被吊销等。消息不含明文业务数据。 */
public class RequestRejectedException extends RuntimeException {
    public enum Reason { BAD_SIGNATURE, UNKNOWN_MEMBER, REVOKED, FORBIDDEN, REPLAY, MALFORMED }

    private final Reason reason;

    public RequestRejectedException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
