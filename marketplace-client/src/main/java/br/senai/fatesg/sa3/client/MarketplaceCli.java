package br.senai.fatesg.sa3.client;

import br.senai.fatesg.sa3.proto.audit.AuditEvent;
import br.senai.fatesg.sa3.proto.audit.AuditQuery;
import br.senai.fatesg.sa3.proto.audit.AuditRecord;
import br.senai.fatesg.sa3.proto.audit.VerifyChainRequest;
import br.senai.fatesg.sa3.proto.audit.VerifyChainResponse;

import java.util.Iterator;

/**
 * Cliente de linha de comando.
 * <pre>
 *   demo                      roteiro completo de validacao SA3 (padrao)
 *   bench [iteracoes] [thr]   medicao de latencia e vazao
 *   audit [limite]            lista a trilha de auditoria (login como admin)
 *   verify                    verifica a integridade da hash chain
 * </pre>
 */
public final class MarketplaceCli {

    private MarketplaceCli() {
    }

    public static void main(String[] args) throws Exception {
        String command = args.length > 0 ? args[0] : "demo";
        int exit;
        try (Sa3Connections conn = new Sa3Connections()) {
            exit = switch (command) {
                case "demo" -> new DemoScenario(conn).run();
                case "bench" -> new Benchmark(conn).run(
                        args.length > 1 ? Integer.parseInt(args[1]) : 1000,
                        args.length > 2 ? Integer.parseInt(args[2]) : 8);
                case "audit" -> audit(conn, args.length > 1 ? Integer.parseInt(args[1]) : 50);
                case "verify" -> verify(conn);
                default -> {
                    System.err.println("comando desconhecido: " + command + " (use demo | bench | audit | verify)");
                    yield 64;
                }
            };
        }
        System.exit(exit);
    }

    private static int audit(Sa3Connections conn, int limit) {
        String admin = conn.login("admin", "Admin@123");
        Iterator<AuditRecord> it = conn.audit(admin).query(AuditQuery.newBuilder().setLimit(limit).build());
        while (it.hasNext()) {
            AuditRecord r = it.next();
            AuditEvent e = r.getEvent();
            System.out.printf("#%d lamport=%d ts=%d svc=%s sub=%s role=%s tenant=%s op=%s res=%s %s/%s ip=%s node=%s req=%s "
                            + "reason=\"%s\" details=%s hash=%s%n",
                    r.getSequence(), r.getAuditLamportTs(), e.getPhysicalTsEpochMs(), e.getService(), e.getSubject(),
                    e.getRole(), e.getTenantId(), e.getOperation(), e.getResource(), e.getOutcome(), e.getStatusCode(),
                    e.getSourceIp(), e.getSourceNode(), e.getRequestId(), e.getReason(), e.getDetailsMap(),
                    r.getHash().substring(0, 12));
        }
        return 0;
    }

    private static int verify(Sa3Connections conn) {
        String admin = conn.login("admin", "Admin@123");
        VerifyChainResponse r = conn.audit(admin).verifyChain(VerifyChainRequest.getDefaultInstance());
        System.out.printf("valida=%s registros=%d primeiro_invalido=%d mensagem=%s head=%s%n", r.getValid(),
                r.getRecordsChecked(), r.getFirstInvalidSequence(), r.getMessage(), r.getHeadHash());
        return r.getValid() ? 0 : 1;
    }
}
