package com.legalvault.server;

/** 权限不足（本地快速失败，例如非管理员尝试登记成员）。 */
public class AccessDeniedException extends RuntimeException {
    public AccessDeniedException(String message) {
        super(message);
    }
}
