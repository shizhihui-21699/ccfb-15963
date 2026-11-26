package com.legalvault.crypto;

/** 密码学层异常，不携带敏感明文。 */
public class CryptoException extends RuntimeException {
    public CryptoException(String message) {
        super(message);
    }

    public CryptoException(String message, Throwable cause) {
        super(message, cause);
    }
}
