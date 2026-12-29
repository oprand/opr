-- Reverse 0002_drop_unused_tables. The tables come back empty, as 0001_initial defines them.

CREATE TABLE public.asn_connectivity (
    asn numeric NOT NULL,
    peers numeric[],
    upstreams numeric[],
    downstreams numeric[],
    meta_updated_at timestamp with time zone NOT NULL
);


CREATE TABLE public.host_ip (
    name text NOT NULL,
    ip inet NOT NULL,
    source text NOT NULL,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT host_ip_source_check CHECK ((source = ANY (ARRAY['dns'::text, 'cc'::text])))
);


COMMENT ON TABLE public.host_ip IS 'Forward name→IP. source is dns (A/AAAA) or cc (Common Crawl WARC-IP-Address). Same (name, ip) from two sources is two rows.';


COMMENT ON COLUMN public.host_ip.source IS 'dns = recursive A/AAAA, cc = Common Crawl extract. Not list names.';


CREATE TABLE public.host_name (
    name text NOT NULL,
    source text[] DEFAULT '{}'::text[] NOT NULL,
    rank_tranco integer,
    rank_umbrella integer,
    rank_crux integer,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    resolved_at timestamp with time zone
);


COMMENT ON TABLE public.host_name IS 'Forward-DNS hostname catalog. name is a lowercased FQDN with no trailing dot. source is the union of list membership {tranco,umbrella,crux}. List ingest leaves resolved_at NULL.';


COMMENT ON COLUMN public.host_name.name IS 'Lowercased FQDN with no trailing dot. Primary key.';


COMMENT ON COLUMN public.host_name.source IS 'List membership union on upsert: tranco, umbrella, crux.';


COMMENT ON COLUMN public.host_name.resolved_at IS 'Set when A/AAAA resolve writes host_ip. NULL means still queued.';


ALTER TABLE ONLY public.host_ip
    ADD CONSTRAINT host_ip_pkey PRIMARY KEY (name, ip, source);


ALTER TABLE ONLY public.host_name
    ADD CONSTRAINT host_name_pkey PRIMARY KEY (name);


CREATE INDEX asn_connectivity_asn ON public.asn_connectivity USING btree (asn);


CREATE INDEX host_ip_ip_gist_idx ON public.host_ip USING gist (ip inet_ops);


ALTER TABLE ONLY public.host_ip
    ADD CONSTRAINT host_ip_name_fkey FOREIGN KEY (name) REFERENCES public.host_name(name) ON DELETE CASCADE;
