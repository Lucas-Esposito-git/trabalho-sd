package br.senai.fatesg.sa3.common;

import br.senai.fatesg.sa3.common.clock.LamportClock;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LamportClockTest {

    @Test
    void tickIncrementaLocalmente() {
        LamportClock c = new LamportClock();
        assertEquals(1, c.tick());
        assertEquals(2, c.tick());
    }

    @Test
    void recebimentoAvancaParaMaximoMaisUm() {
        LamportClock c = new LamportClock();
        c.tick();
        assertEquals(11, c.update(10));
        assertEquals(12, c.update(3)); // carimbo antigo nao faz o relogio retroceder
    }

    @Test
    void ordemCausalEntreDoisNos() {
        LamportClock a = new LamportClock();
        LamportClock b = new LamportClock();
        long envio = a.tick();
        long recebimento = b.update(envio);
        assertTrue(recebimento > envio, "evento de recebimento deve ser posterior ao envio");
    }
}
