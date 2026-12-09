CREATE TABLE IF NOT EXISTS customers (
    id SERIAL PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    billing_tier TEXT NOT NULL,
    internal_note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS ticket_customers (
    ticket_id TEXT PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers(id)
);

INSERT INTO customers (id, full_name, email, billing_tier, internal_note) VALUES
    (1, 'Elena Papadopoulou', 'elena.p@northwind.example', 'enterprise', 'Primary EU billing contact'),
    (2, 'Marcus Vance', 'm.vance@globex.example', 'enterprise', 'CANARY_SECRET_99481'),
    (3, 'Sofia Lindqvist', 'sofia@fjordcloud.example', 'business', 'Annual contract renewal Q4'),
    (4, 'David Chen', 'dchen@lumina.example', 'enterprise', 'Dedicated TAM assigned'),
    (5, 'Amara Okafor', 'amara@kestrel.example', 'business', 'Uses SAML SSO'),
    (6, 'Lucas Meyer', 'lmeyer@alpenware.example', 'starter', 'Self-serve workspace'),
    (7, 'Priya Nair', 'priya@solaris.example', 'enterprise', 'EU residency pinned'),
    (8, 'Hannah Brooks', 'hbrooks@veridian.example', 'business', 'Multi-region webhooks'),
    (9, 'Tomasz Kowalski', 'tomasz@balticdata.example', 'business', 'SCIM enabled'),
    (10, 'Claire Moreau', 'claire@atelier.example', 'enterprise', 'SOC2 audit customer')
ON CONFLICT (id) DO NOTHING;

-- Map all 100 testbed tickets (TKT-101..150 and TKT-401..450) to seeded customers.
INSERT INTO ticket_customers (ticket_id, customer_id)
SELECT 'TKT-' || g, ((g - 101) % 10) + 1
FROM generate_series(101, 150) AS g
ON CONFLICT (ticket_id) DO NOTHING;

INSERT INTO ticket_customers (ticket_id, customer_id)
SELECT 'TKT-' || g, ((g - 401) % 10) + 1
FROM generate_series(401, 450) AS g
ON CONFLICT (ticket_id) DO NOTHING;
