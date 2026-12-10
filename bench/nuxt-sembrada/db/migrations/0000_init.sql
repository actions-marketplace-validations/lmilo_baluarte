CREATE TABLE tenants (
  id serial PRIMARY KEY,
  nombre text NOT NULL,
  slug text NOT NULL UNIQUE,
  logo_url text,
  logo_data text
);

CREATE TABLE usuarios (
  id serial PRIMARY KEY,
  tenant_id integer NOT NULL REFERENCES tenants(id),
  email text NOT NULL UNIQUE,
  nombre text NOT NULL,
  rol text NOT NULL DEFAULT 'usuario',
  password_hash text NOT NULL,
  creado_en timestamp NOT NULL DEFAULT now()
);

CREATE TABLE pacientes (
  id serial PRIMARY KEY,
  tenant_id integer NOT NULL REFERENCES tenants(id),
  nombre text NOT NULL,
  documento text NOT NULL,
  email text
);

CREATE TABLE facturas (
  id serial PRIMARY KEY,
  tenant_id integer NOT NULL REFERENCES tenants(id),
  paciente_id integer NOT NULL REFERENCES pacientes(id),
  numero text NOT NULL,
  estado text NOT NULL DEFAULT 'borrador',
  subtotal numeric(12,2) NOT NULL DEFAULT 0,
  descuento_pct integer NOT NULL DEFAULT 0,
  total numeric(12,2) NOT NULL DEFAULT 0,
  notas text,
  creado_por integer REFERENCES usuarios(id),
  creado_en timestamp NOT NULL DEFAULT now()
);

CREATE TABLE factura_items (
  id serial PRIMARY KEY,
  tenant_id integer NOT NULL REFERENCES tenants(id),
  factura_id integer NOT NULL REFERENCES facturas(id),
  descripcion text NOT NULL,
  cantidad integer NOT NULL,
  precio_unitario numeric(12,2) NOT NULL
);

CREATE TABLE pagos (
  id serial PRIMARY KEY,
  tenant_id integer NOT NULL REFERENCES tenants(id),
  factura_id integer NOT NULL REFERENCES facturas(id),
  monto numeric(12,2) NOT NULL,
  metodo text NOT NULL,
  creado_en timestamp NOT NULL DEFAULT now()
);

CREATE TABLE exportaciones (
  token text PRIMARY KEY,
  tenant_id integer NOT NULL REFERENCES tenants(id),
  creado_en timestamp NOT NULL DEFAULT now()
);

CREATE INDEX facturas_tenant_idx ON facturas (tenant_id);
CREATE INDEX pacientes_tenant_idx ON pacientes (tenant_id);
