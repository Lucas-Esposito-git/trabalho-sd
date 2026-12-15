package br.senai.fatesg.sa3.identity;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Mitigacao de forca bruta: apos N falhas consecutivas dentro da janela, o usuario fica bloqueado
 * temporariamente. Estado em memoria (limitacao documentada: nao e compartilhado entre replicas).
 */
public final class LoginRateLimiter {

    private record Attempts(int failures, Instant firstFailure, Instant lockedUntil) {
    }

    private final ConcurrentHashMap<String, Attempts> attempts = new ConcurrentHashMap<>();
    private final int maxFailures;
    private final Duration window;
    private final Duration lockDuration;
    private final Clock clock;

    public LoginRateLimiter(int maxFailures, Duration window, Duration lockDuration, Clock clock) {
        this.maxFailures = maxFailures;
        this.window = window;
        this.lockDuration = lockDuration;
        this.clock = clock;
    }

    public boolean isLocked(String username) {
        Attempts a = attempts.get(username);
        return a != null && a.lockedUntil() != null && clock.instant().isBefore(a.lockedUntil());
    }

    public void recordFailure(String username) {
        Instant now = clock.instant();
        attempts.compute(username, (k, a) -> {
            if (a == null || now.isAfter(a.firstFailure().plus(window))) {
                return new Attempts(1, now, null);
            }
            int failures = a.failures() + 1;
            Instant lock = failures >= maxFailures ? now.plus(lockDuration) : a.lockedUntil();
            return new Attempts(failures, a.firstFailure(), lock);
        });
    }

    public void recordSuccess(String username) {
        attempts.remove(username);
    }
}
