CREATE FUNCTION public.tenant_de_usuario(p_email text) RETURNS integer
LANGUAGE sql SECURITY DEFINER
AS $$
  SELECT tenant_id FROM usuarios WHERE email = p_email
$$;

CREATE FUNCTION public.total_facturado(p_tenant integer) RETURNS numeric
LANGUAGE sql SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT COALESCE(sum(total), 0) FROM public.facturas WHERE tenant_id = p_tenant
$$;
REVOKE EXECUTE ON FUNCTION public.total_facturado(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.total_facturado(integer) TO facturin_app;
