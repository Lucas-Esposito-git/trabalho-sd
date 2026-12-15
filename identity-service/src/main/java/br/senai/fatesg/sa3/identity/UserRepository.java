package br.senai.fatesg.sa3.identity;

import br.senai.fatesg.sa3.proto.common.Role;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;

/** Acesso JDBC a tabela de usuarios (senhas armazenadas apenas como hash BCrypt). */
public final class UserRepository {

    public record User(String id, String username, String passwordHash, Role role, String tenantId, boolean active) {
    }

    private final DataSource dataSource;

    public UserRepository(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public Optional<User> findByUsername(String username) throws SQLException {
        String sql = "SELECT id, username, password_hash, role, tenant_id, active FROM users WHERE username = ?";
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(new User(rs.getString("id"), rs.getString("username"), rs.getString("password_hash"),
                        Role.valueOf(rs.getString("role")), rs.getString("tenant_id"), rs.getBoolean("active")));
            }
        }
    }

    public long count() throws SQLException {
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement("SELECT count(*) FROM users");
             ResultSet rs = ps.executeQuery()) {
            rs.next();
            return rs.getLong(1);
        }
    }

    public void insert(User u) throws SQLException {
        String sql = "INSERT INTO users (id, username, password_hash, role, tenant_id, active) VALUES (?,?,?,?,?,?) "
                + "ON CONFLICT (username) DO NOTHING";
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, u.id());
            ps.setString(2, u.username());
            ps.setString(3, u.passwordHash());
            ps.setString(4, u.role().name());
            ps.setString(5, u.tenantId());
            ps.setBoolean(6, u.active());
            ps.executeUpdate();
        }
    }
}
