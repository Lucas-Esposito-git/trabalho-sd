package br.senai.fatesg.sa3.marketplace.repository;

import br.senai.fatesg.sa3.proto.marketplace.Order;
import br.senai.fatesg.sa3.proto.marketplace.OrderStatus;
import br.senai.fatesg.sa3.proto.marketplace.Payout;
import br.senai.fatesg.sa3.proto.marketplace.Product;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Acesso JDBC ao banco do marketplace. Os filtros de tenant/entregador sao aplicados <b>na propria consulta SQL</b>
 * (isolamento por construcao), e nao filtrando a lista depois de carregada.
 */
public final class MarketplaceRepository {

    @FunctionalInterface
    public interface SqlWork<T> {
        T run(Connection connection) throws Exception;
    }

    private final DataSource dataSource;

    public MarketplaceRepository(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    /** Executa o trabalho numa transacao; qualquer excecao provoca rollback e e repropagada. */
    public <T> T inTransaction(SqlWork<T> work) throws Exception {
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            try {
                T result = work.run(c);
                c.commit();
                return result;
            } catch (Exception e) {
                c.rollback();
                throw e;
            } finally {
                c.setAutoCommit(true);
            }
        }
    }

    // Produtos

    public List<Product> listProducts(String tenantOrNull) throws SQLException {
        String sql = "SELECT product_id, merchant_id, name, price_cents, version FROM products "
                + "WHERE (?::text IS NULL OR merchant_id = ?) ORDER BY product_id";
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, tenantOrNull);
            ps.setString(2, tenantOrNull);
            try (ResultSet rs = ps.executeQuery()) {
                List<Product> list = new ArrayList<>();
                while (rs.next()) {
                    list.add(product(rs));
                }
                return list;
            }
        }
    }

    public Optional<Product> findProductForUpdate(Connection c, String productId) throws SQLException {
        String sql = "SELECT product_id, merchant_id, name, price_cents, version FROM products WHERE product_id = ? FOR UPDATE";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, productId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(product(rs)) : Optional.empty();
            }
        }
    }

    public Product updatePrice(Connection c, Product current, long newPriceCents) throws SQLException {
        String sql = "UPDATE products SET price_cents = ?, version = version + 1, updated_at = now() WHERE product_id = ?";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setLong(1, newPriceCents);
            ps.setString(2, current.getProductId());
            ps.executeUpdate();
        }
        return current.toBuilder().setPriceCents(newPriceCents).setVersion(current.getVersion() + 1).build();
    }

    public void insertPriceHistory(Connection c, String productId, long oldPrice, long newPrice, String changedBy,
                                   String reason, String requestId) throws SQLException {
        String sql = "INSERT INTO price_history (product_id, old_price_cents, new_price_cents, changed_by, reason, request_id) "
                + "VALUES (?,?,?,?,?,?)";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, productId);
            ps.setLong(2, oldPrice);
            ps.setLong(3, newPrice);
            ps.setString(4, changedBy);
            ps.setString(5, reason);
            ps.setString(6, requestId);
            ps.executeUpdate();
        }
    }

    private static Product product(ResultSet rs) throws SQLException {
        return Product.newBuilder()
                .setProductId(rs.getString("product_id"))
                .setMerchantId(rs.getString("merchant_id"))
                .setName(rs.getString("name"))
                .setPriceCents(rs.getLong("price_cents"))
                .setVersion(rs.getLong("version"))
                .build();
    }

    // Pedidos

    public List<Order> listOrders(String tenantOrNull, String courierOrNull, OrderStatus statusOrNull) throws SQLException {
        String sql = "SELECT order_id, merchant_id, courier_id, customer_name, total_cents, status, updated_at FROM orders "
                + "WHERE (?::text IS NULL OR merchant_id = ?) AND (?::text IS NULL OR courier_id = ?) "
                + "AND (?::text IS NULL OR status = ?) ORDER BY order_id";
        String status = statusOrNull == null ? null : statusOrNull.name();
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, tenantOrNull);
            ps.setString(2, tenantOrNull);
            ps.setString(3, courierOrNull);
            ps.setString(4, courierOrNull);
            ps.setString(5, status);
            ps.setString(6, status);
            try (ResultSet rs = ps.executeQuery()) {
                List<Order> list = new ArrayList<>();
                while (rs.next()) {
                    list.add(order(rs));
                }
                return list;
            }
        }
    }

    public Optional<Order> findOrder(String orderId) throws SQLException {
        try (Connection c = dataSource.getConnection()) {
            return findOrder(c, orderId, false);
        }
    }

    public Optional<Order> findOrder(Connection c, String orderId, boolean forUpdate) throws SQLException {
        String sql = "SELECT order_id, merchant_id, courier_id, customer_name, total_cents, status, updated_at FROM orders "
                + "WHERE order_id = ?" + (forUpdate ? " FOR UPDATE" : "");
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, orderId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(order(rs)) : Optional.empty();
            }
        }
    }

    public Order updateOrderStatus(Connection c, Order current, OrderStatus newStatus) throws SQLException {
        String sql = "UPDATE orders SET status = ?, updated_at = now() WHERE order_id = ?";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, newStatus.name());
            ps.setString(2, current.getOrderId());
            ps.executeUpdate();
        }
        return findOrder(c, current.getOrderId(), false).orElseThrow();
    }

    public void insertStatusHistory(Connection c, String orderId, OrderStatus from, OrderStatus to, String changedBy,
                                    String reason, String requestId) throws SQLException {
        String sql = "INSERT INTO order_status_history (order_id, from_status, to_status, changed_by, reason, request_id) "
                + "VALUES (?,?,?,?,?,?)";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, orderId);
            ps.setString(2, from.name());
            ps.setString(3, to.name());
            ps.setString(4, changedBy);
            ps.setString(5, reason);
            ps.setString(6, requestId);
            ps.executeUpdate();
        }
    }

    private static Order order(ResultSet rs) throws SQLException {
        String courier = rs.getString("courier_id");
        return Order.newBuilder()
                .setOrderId(rs.getString("order_id"))
                .setMerchantId(rs.getString("merchant_id"))
                .setCourierId(courier == null ? "" : courier)
                .setCustomerName(rs.getString("customer_name"))
                .setTotalCents(rs.getLong("total_cents"))
                .setStatus(OrderStatus.valueOf(rs.getString("status")))
                .setUpdatedAtEpochMs(rs.getTimestamp("updated_at").getTime())
                .build();
    }

    // Repasses

    public List<Payout> listPayouts(String tenantOrNull) throws SQLException {
        String sql = "SELECT payout_id, merchant_id, period, gross_cents, fee_cents, net_cents, status FROM payouts "
                + "WHERE (?::text IS NULL OR merchant_id = ?) ORDER BY payout_id";
        try (Connection c = dataSource.getConnection(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, tenantOrNull);
            ps.setString(2, tenantOrNull);
            try (ResultSet rs = ps.executeQuery()) {
                List<Payout> list = new ArrayList<>();
                while (rs.next()) {
                    list.add(Payout.newBuilder()
                            .setPayoutId(rs.getString("payout_id"))
                            .setMerchantId(rs.getString("merchant_id"))
                            .setPeriod(rs.getString("period"))
                            .setGrossCents(rs.getLong("gross_cents"))
                            .setFeeCents(rs.getLong("fee_cents"))
                            .setNetCents(rs.getLong("net_cents"))
                            .setStatus(rs.getString("status"))
                            .build());
                }
                return list;
            }
        }
    }
}
