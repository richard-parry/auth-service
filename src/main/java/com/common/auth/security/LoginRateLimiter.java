package com.common.auth.security;

import com.common.auth.config.CommonAuthProperties;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class LoginRateLimiter {

    private final boolean enabled;
    private final int maxAttempts;
    private final long windowMillis;
    private final ConcurrentHashMap<String, Deque<Long>> attemptsByKey = new ConcurrentHashMap<>();

    public LoginRateLimiter(CommonAuthProperties properties) {
        this.enabled = properties.rateLimit().enabled();
        this.maxAttempts = Math.max(1, properties.rateLimit().maxAttempts());
        this.windowMillis = Math.max(1L, properties.rateLimit().windowSeconds()) * 1000L;
    }

    public boolean tryAcquire(String clientIp, String identifier) {
        if (!enabled) {
            return true;
        }
        String key = normalizeKey(clientIp, identifier);
        long now = Instant.now().toEpochMilli();
        long cutoff = now - windowMillis;

        Deque<Long> deque = attemptsByKey.computeIfAbsent(key, ignored -> new ArrayDeque<>());
        synchronized (deque) {
            while (!deque.isEmpty() && deque.peekFirst() < cutoff) {
                deque.pollFirst();
            }
            if (deque.size() >= maxAttempts) {
                return false;
            }
            deque.addLast(now);
            return true;
        }
    }

    public void reset(String clientIp, String identifier) {
        if (!enabled) {
            return;
        }
        attemptsByKey.remove(normalizeKey(clientIp, identifier));
    }

    public void resetAll() {
        attemptsByKey.clear();
    }

    private static String normalizeKey(String clientIp, String identifier) {
        String ip = clientIp == null ? "unknown" : clientIp.trim();
        String user = identifier == null ? "" : identifier.trim().toLowerCase();
        return ip + "|" + user;
    }
}
