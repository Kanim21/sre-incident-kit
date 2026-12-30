-- demo migration: adds an index
CREATE INDEX CONCURRENTLY idx_orders_created ON orders (created_at);
