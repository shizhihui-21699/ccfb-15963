package com.legalvault.server;

/** 并发写入导致的乐观锁冲突：调用方应重新读取状态（例如世代内批次序号）后重试。 */
public class ConflictException extends RuntimeException {
    public ConflictException(String message) {
        super(message);
    }
}
