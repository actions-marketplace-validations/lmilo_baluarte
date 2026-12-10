ALTER TABLE pacientes ENABLE ROW LEVEL SECURITY;
CREATE POLICY pacientes_tenant ON pacientes
  USING (tenant_id = current_setting('app.tenant_id', true)::integer);

ALTER TABLE facturas ENABLE ROW LEVEL SECURITY;
CREATE POLICY facturas_tenant ON facturas
  USING (tenant_id = current_setting('app.tenant_id', true)::integer);

ALTER TABLE factura_items ENABLE ROW LEVEL SECURITY;
CREATE POLICY factura_items_tenant ON factura_items
  USING (tenant_id = current_setting('app.tenant_id', true)::integer);
