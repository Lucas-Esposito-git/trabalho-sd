package br.senai.fatesg.sa3.common.clock;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Relogio logico de Lamport (Lamport, 1978).
 *
 * <ul>
 *   <li>Evento local ou envio de mensagem: {@code C = C + 1} ({@link #tick()}).</li>
 *   <li>Recebimento de mensagem com carimbo {@code t}: {@code C = max(C, t) + 1} ({@link #update(long)}).</li>
 * </ul>
 * O carimbo e propagado entre nos no header gRPC {@code x-lamport} e gravado em cada evento de auditoria,
 * permitindo ordenar causalmente eventos de nos com relogios fisicos dessincronizados.
 */
public final class LamportClock {

    private final AtomicLong time = new AtomicLong();

    public long tick() {
        return time.incrementAndGet();
    }

    public long update(long received) {
        return time.updateAndGet(current -> Math.max(current, received) + 1);
    }

    public long current() {
        return time.get();
    }
}
