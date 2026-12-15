package br.senai.fatesg.sa3.audit;

import br.senai.fatesg.sa3.proto.audit.AuditEvent;
import br.senai.fatesg.sa3.proto.audit.AuditQuery;
import br.senai.fatesg.sa3.proto.audit.AuditRecord;
import br.senai.fatesg.sa3.proto.audit.EventType;
import br.senai.fatesg.sa3.proto.audit.Outcome;
import br.senai.fatesg.sa3.proto.audit.VerifyChainResponse;
import com.google.protobuf.InvalidProtocolBufferException;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

/**
 * Repositorio append-only da trilha de auditoria (PostgreSQL). Imutabilidade garantida em tres camadas:
 * <ol>
 *   <li>o usuario de banco da aplicacao (audit_app) so possui privilegios INSERT e SELECT;</li>
 *   <li>triggers rejeitam UPDATE, DELETE e TRUNCATE na tabela (ver infra/postgres/init);</li>
 *   <li>encadeamento SHA-256 permite detectar adulteracao feita por superusuario ({@link #verifyChain()}).</li>
 * </ol>
 * A insercao e serializada por um advisory lock transacional, garantindo ordem total (sequence) consistente
 * com o encadeamento mesmo com varias requisicoes concorrentes.
 */
public final class AuditStore {

    private static final long CHAIN_LOCK_ID = 4_242_001L;

    public record AppendResult(long sequence, String hash, long auditLamport, boolean duplicate) {
    }

    private final DataSource dataSource;

    public AuditStore(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public AppendResult append(AuditEvent event, String emitterCn, long auditLamport) throws SQLException {
        UUID eventId = UUID.fromString(event.getEventId());
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            try {
                try (PreparedStatement lock = c.prepareStatement("SELECT pg_advisory_xact_lock(?)")) {
                    lock.setLong(1, CHAIN_LOCK_ID);
                    lock.execute();
                }
                // idempotencia: o mesmo event_id reenviado pela outbox nao gera novo registro
                try (PreparedStatement dup = c.prepareStatement(
                        "SELECT sequence, hash, audit_lamport_ts FROM audit_events WHERE event_id = ?")) {
                    dup.setObject(1, eventId);
                    try (ResultSet rs = dup.executeQuery()) {
                        if (rs.next()) {
                            c.commit();
                            return new AppendResult(rs.getLong(1), rs.getString(2), rs.getLong(3), true);
                        }
                    }
                }
                long prevSeq = 0;
                String prevHash = AuditHasher.GENESIS;
                try (PreparedStatement last = c.prepareStatement(
                        "SELECT sequence, hash FROM audit_events ORDER BY sequence DESC LIMIT 1");
                     ResultSet rs = last.executeQuery()) {
                    if (rs.next()) {
                        prevSeq = rs.getLong(1);
                        prevHash = rs.getString(2);
                    }
                }
                long seq = prevSeq + 1;
                long receivedAt = System.currentTimeMillis();
                byte[] payload = event.toByteArray();
                String hash = AuditHasher.hash(prevHash, seq, auditLamport, receivedAt, emitterCn, payload);

                String sql = "INSERT INTO audit_events (sequence, event_id, event_type, outcome, subject, role, tenant_id, "
                        + "operation, resource, status_code, source_ip, source_node, request_id, service, lamport_ts, "
                        + "audit_lamport_ts, physical_ts, received_at_ms, emitter_cn, payload, prev_hash, hash) "
                        + "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    int i = 1;
                    ps.setLong(i++, seq);
                    ps.setObject(i++, eventId);
                    ps.setString(i++, event.getEventType().name());
                    ps.setString(i++, event.getOutcome().name());
                    ps.setString(i++, event.getSubject());
                    ps.setString(i++, event.getRole());
                    ps.setString(i++, event.getTenantId());
                    ps.setString(i++, event.getOperation());
                    ps.setString(i++, event.getResource());
                    ps.setString(i++, event.getStatusCode());
                    ps.setString(i++, event.getSourceIp());
                    ps.setString(i++, event.getSourceNode());
                    ps.setString(i++, event.getRequestId());
                    ps.setString(i++, event.getService());
                    ps.setLong(i++, event.getLamportTs());
                    ps.setLong(i++, auditLamport);
                    ps.setTimestamp(i++, new Timestamp(event.getPhysicalTsEpochMs()));
                    ps.setLong(i++, receivedAt);
                    ps.setString(i++, emitterCn);
                    ps.setBytes(i++, payload);
                    ps.setString(i++, prevHash);
                    ps.setString(i, hash);
                    ps.executeUpdate();
                }
                c.commit();
                return new AppendResult(seq, hash, auditLamport, false);
            } catch (SQLException | RuntimeException e) {
                c.rollback();
                throw e;
            }
        }
    }

    public void query(AuditQuery q, Consumer<AuditRecord> sink) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT sequence, payload, audit_lamport_ts, received_at_ms, emitter_cn, "
                + "prev_hash, hash FROM audit_events WHERE sequence >= ?");
        List<Object> params = new ArrayList<>();
        params.add(Math.max(q.getFromSequence(), 1));
        if (!q.getSubject().isBlank()) {
            sql.append(" AND subject = ?");
            params.add(q.getSubject());
        }
        if (!q.getTenantId().isBlank()) {
            sql.append(" AND tenant_id = ?");
            params.add(q.getTenantId());
        }
        if (q.getOutcome() != Outcome.OUTCOME_UNSPECIFIED && q.getOutcome() != Outcome.UNRECOGNIZED) {
            sql.append(" AND outcome = ?");
            params.add(q.getOutcome().name());
        }
        if (q.getEventType() != EventType.EVENT_TYPE_UNSPECIFIED && q.getEventType() != EventType.UNRECOGNIZED) {
            sql.append(" AND event_type = ?");
            params.add(q.getEventType().name());
        }
        int limit = q.getLimit() <= 0 ? 100 : Math.min(q.getLimit(), 1000);
        sql.append(" ORDER BY sequence LIMIT ").append(limit);

        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql.toString())) {
            for (int i = 0; i < params.size(); i++) {
                ps.setObject(i + 1, params.get(i));
            }
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    sink.accept(AuditRecord.newBuilder()
                            .setSequence(rs.getLong("sequence"))
                            .setEvent(parse(rs.getBytes("payload")))
                            .setAuditLamportTs(rs.getLong("audit_lamport_ts"))
                            .setReceivedAtEpochMs(rs.getLong("received_at_ms"))
                            .setEmitterCn(rs.getString("emitter_cn"))
                            .setPrevHash(rs.getString("prev_hash"))
                            .setHash(rs.getString("hash"))
                            .build());
                }
            }
        }
    }

    /** Recalcula toda a cadeia e confere os campos indexados contra o payload original. */
    public VerifyChainResponse verifyChain() throws SQLException {
        String sql = "SELECT sequence, event_id, subject, outcome, event_type, audit_lamport_ts, received_at_ms, "
                + "emitter_cn, payload, prev_hash, hash FROM audit_events ORDER BY sequence";
        long expectedSeq = 1;
        String expectedPrev = AuditHasher.GENESIS;
        long checked = 0;
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false); // necessario para o fetchSize (cursor) do driver PostgreSQL
            try (PreparedStatement ps = c.prepareStatement(sql)) {
                ps.setFetchSize(500);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        long seq = rs.getLong("sequence");
                        byte[] payload = rs.getBytes("payload");
                        String problem = null;
                        if (seq != expectedSeq) {
                            problem = "lacuna na sequencia (esperado " + expectedSeq + ")";
                        } else if (!expectedPrev.equals(rs.getString("prev_hash"))) {
                            problem = "prev_hash nao corresponde ao registro anterior";
                        } else {
                            String recomputed = AuditHasher.hash(expectedPrev, seq, rs.getLong("audit_lamport_ts"),
                                    rs.getLong("received_at_ms"), rs.getString("emitter_cn"), payload);
                            if (!recomputed.equals(rs.getString("hash"))) {
                                problem = "hash recalculado diverge (registro adulterado)";
                            } else {
                                AuditEvent e = parse(payload);
                                if (!e.getEventId().equals(rs.getObject("event_id").toString())
                                        || !e.getSubject().equals(rs.getString("subject"))
                                        || !e.getOutcome().name().equals(rs.getString("outcome"))
                                        || !e.getEventType().name().equals(rs.getString("event_type"))) {
                                    problem = "colunas indexadas divergem do payload assinado";
                                }
                            }
                        }
                        checked++;
                        if (problem != null) {
                            c.rollback();
                            return VerifyChainResponse.newBuilder().setValid(false).setRecordsChecked(checked)
                                    .setFirstInvalidSequence(seq).setMessage(problem).setHeadHash(expectedPrev).build();
                        }
                        expectedPrev = rs.getString("hash");
                        expectedSeq++;
                    }
                }
            }
            c.rollback();
        }
        return VerifyChainResponse.newBuilder().setValid(true).setRecordsChecked(checked)
                .setMessage("cadeia integra").setHeadHash(expectedPrev).build();
    }

    private static AuditEvent parse(byte[] payload) {
        try {
            return AuditEvent.parseFrom(payload);
        } catch (InvalidProtocolBufferException e) {
            throw new IllegalStateException("payload de auditoria corrompido", e);
        }
    }
}
