-- Drop three tables that 0001_initial creates and no opr code reads or writes.
-- The forward-DNS tables in use are fdns_host_ip and fdns_host_name.
-- One statement, so the three go together or not at all. host_ip has a foreign
-- key to host_name. No CASCADE: anything else that depends on these tables
-- fails the migration instead of being dropped with them.

DROP TABLE IF EXISTS public.host_ip, public.host_name, public.asn_connectivity;
