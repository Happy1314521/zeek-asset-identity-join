# Stage 2: enrich JoinRec records with software.log and known_services.log data.
@load base/frameworks/cluster
@load base/frameworks/software
@load policy/protocols/conn/known-services
@load base/utils/strings
@load ./00_common
@load ./02_arp_dhcp_join

module AssetsAttachJoinState;

export {
	redef enum Log::ID += { LOG };

	const cache_expire = 900secs &redef;

	# Quiet window after the last JoinState update before final output.
	const state_wait = 30secs &redef;

	# In-memory state for one JoinRec and its attached enrichment records.
	type JoinState: record {
		join_key: string;

		base: AssetsJoin::JoinRec;

		created_ts: time;

		last_update_ts: time;

		software: table[string] of Software::Info &optional;

		knownservices: table[string] of Known::ServicesInfo &optional;
	};

	# IP-level reverse index and cache for out-of-order enrichment records.
	type HostBucket: record {
		keys: set[string] &optional;

		software: table[string] of Software::Info &optional;

		knownservices: table[string] of Known::ServicesInfo &optional;
	};

	# Final log record written to assets_join_state_stage2.log.
	type Info: record {
		ts: time &log;
		flush_reason: string &log;
		complete: bool &log;

		join_key: string &log;
		created_ts: time &log;
		last_update_ts: time &log;

		software_seen: bool &log;
		knownservices_seen: bool &log;
		software_count: count &log;
		knownservices_count: count &log;
		attach_state: string &log;

		base: AssetsJoin::JoinRec &log &optional;

		software_match_source: string &log &optional;
		software_host: addr &log &optional;
		software_host_p: port &log &optional;
		software_name: string &log &optional;
		software_software_type: Software::Type &log &optional;
		software_ts: time &log &optional;
		software_version: Software::Version &log &optional;
		software_unparsed_version: string &log &optional;

		knownservices_match_source: string &log &optional;
		knownservices_ts: time &log &optional;
		knownservices_host: addr &log &optional;
		knownservices_port_num: port &log &optional;
		knownservices_port_proto: transport_proto &log &optional;
		knownservices_service: set[string] &log &optional;
	};

	global log_assets_join_state: event(rec: Info);

	global software_sync: event(host: addr, rec: Software::Info);

	global knownservices_sync: event(host: addr, rec: Known::ServicesInfo);

	global expire_state: function(t: table[string] of JoinState, key: string): interval;
}

global states: table[string] of JoinState
	&write_expire=state_wait
	&expire_func=expire_state;

# by_ip uses create_expire so active IPs do not keep old enrichment forever.
global by_ip: table[addr] of HostBucket
	&create_expire=cache_expire;

event zeek_init()
	{
	Log::create_stream(LOG, Log::Stream(
		$columns=Info,
		$ev=log_assets_join_state,
		$path="assets_join_state_stage2"));
	}

function join_key_for(rec: AssetsJoin::JoinRec): string
	{
	local arp_ip = "-";
	local assign_ip = "-";
	local client_ip = "-";
	local arp_ts = "-";
	local dhcp_ts = "-";

	if ( rec?$arp_orig_h )
		arp_ip = fmt("%s", rec$arp_orig_h);

	if ( rec?$dhcp_assigned_addr )
		assign_ip = fmt("%s", rec$dhcp_assigned_addr);

	if ( rec?$dhcp_client_addr )
		client_ip = fmt("%s", rec$dhcp_client_addr);

	if ( rec?$arp_ts )
		arp_ts = fmt("%.6f", rec$arp_ts);

	if ( rec?$dhcp_ts )
		dhcp_ts = fmt("%.6f", rec$dhcp_ts);

	return fmt("%s|middle=%.6f|arp=%s|assign=%s|client=%s|arp_ts=%s|dhcp_ts=%s",
		rec$mac_key, rec$middle_ts, arp_ip, assign_ip, client_ip, arp_ts, dhcp_ts);
	}

function ips_of(rec: AssetsJoin::JoinRec): set[addr]
	{
	local ips: set[addr] = set();

	if ( rec?$arp_orig_h )
		add ips[rec$arp_orig_h];

	if ( rec?$dhcp_assigned_addr )
		add ips[rec$dhcp_assigned_addr];

	if ( rec?$dhcp_client_addr )
		add ips[rec$dhcp_client_addr];

	return ips;
	}

function software_key(rec: Software::Info): string
	{
	local host_p = "-";
	local name = "-";
	local version = "-";

	if ( rec?$host_p )
		host_p = fmt("%s", rec$host_p);

	if ( rec?$name )
		name = rec$name;

	if ( rec?$unparsed_version )
		version = rec$unparsed_version;
	else if ( rec?$version )
		version = fmt("%s", rec$version);

	return fmt("host=%s|port=%s|type=%s|name=%s|version=%s",
		rec$host, host_p, rec$software_type, name, version);
	}

function knownservices_key(rec: Known::ServicesInfo): string
	{
	return fmt("host=%s|port=%s|proto=%s|service=%s",
		rec$host,
		rec$port_num,
		rec$port_proto,
		join_string_set(rec$service, ","));
	}

function match_source(host: addr, rec: AssetsJoin::JoinRec): string
	{
	local a = rec?$arp_orig_h && host == rec$arp_orig_h;
	local b = rec?$dhcp_assigned_addr && host == rec$dhcp_assigned_addr;
	local c = rec?$dhcp_client_addr && host == rec$dhcp_client_addr;

	if ( a && b && c )
		return "arp_assign_client";
	if ( a && b )
		return "arp_assign";
	if ( a && c )
		return "arp_client";
	if ( b && c )
		return "assign_client";
	if ( a )
		return "arp";
	if ( b )
		return "assign";
	if ( c )
		return "client";

	return "no_match";
	}

function add_sw_to_state(key: string, rec: Software::Info)
	{
	if ( key !in states )
		return;

	local st = states[key];
	local m: table[string] of Software::Info = table();
	local k = software_key(rec);

	if ( st?$software )
		m = st$software;

	if ( k in m )
		return;

	m[k] = rec;
	st$software = m;
	st$last_update_ts = network_time();

	states[key] = st;
	}

function add_ks_to_state(key: string, rec: Known::ServicesInfo)
	{
	if ( key !in states )
		return;

	local st = states[key];
	local m: table[string] of Known::ServicesInfo = table();
	local k = knownservices_key(rec);

	if ( st?$knownservices )
		m = st$knownservices;

	if ( k in m )
		return;

	m[k] = rec;
	st$knownservices = m;
	st$last_update_ts = network_time();

	states[key] = st;
	}

function base_out(st: JoinState, reason: string, attach_state: string): Info
	{
	local sw_count: count = 0;
	local ks_count: count = 0;

	if ( st?$software )
		sw_count = |st$software|;

	if ( st?$knownservices )
		ks_count = |st$knownservices|;

	return [
		$ts=network_time(),
		$flush_reason=reason,
		$complete=sw_count > 0 && ks_count > 0,
		$join_key=st$join_key,
		$created_ts=st$created_ts,
		$last_update_ts=st$last_update_ts,
		$software_seen=sw_count > 0,
		$knownservices_seen=ks_count > 0,
		$software_count=sw_count,
		$knownservices_count=ks_count,
		$attach_state=attach_state,
		$base=st$base
	];
	}

function add_sw_fields(out: Info, base: AssetsJoin::JoinRec, sw: Software::Info): Info
	{
	out$software_match_source = match_source(sw$host, base);

	if ( sw?$host )
		out$software_host = sw$host;
	if ( sw?$host_p )
		out$software_host_p = sw$host_p;
	if ( sw?$name )
		out$software_name = sw$name;
	if ( sw?$software_type )
		out$software_software_type = sw$software_type;
	if ( sw?$ts )
		out$software_ts = sw$ts;
	if ( sw?$version )
		out$software_version = sw$version;
	if ( sw?$unparsed_version )
		out$software_unparsed_version = sw$unparsed_version;

	return out;
	}

function add_ks_fields(out: Info, base: AssetsJoin::JoinRec, ks: Known::ServicesInfo): Info
	{
	out$knownservices_match_source = match_source(ks$host, base);

	if ( ks?$ts )
		out$knownservices_ts = ks$ts;
	if ( ks?$host )
		out$knownservices_host = ks$host;
	if ( ks?$port_num )
		out$knownservices_port_num = ks$port_num;
	if ( ks?$port_proto )
		out$knownservices_port_proto = ks$port_proto;
	if ( ks?$service )
		out$knownservices_service = ks$service;

	return out;
	}

function flush_value(st: JoinState, reason: string)
	{
	local has_sw = st?$software && |st$software| > 0;
	local has_ks = st?$knownservices && |st$knownservices| > 0;

	if ( ! has_sw && ! has_ks )
		{
		Log::write(LOG, base_out(st, reason, "base_only"));
		return;
		}

	if ( has_sw && ! has_ks )
		{
		for ( sw_k in st$software )
			Log::write(LOG, add_sw_fields(base_out(st, reason, "software_only"), st$base, st$software[sw_k]));

		return;
		}

	if ( ! has_sw && has_ks )
		{
		for ( ks_k in st$knownservices )
			Log::write(LOG, add_ks_fields(base_out(st, reason, "knownservices_only"), st$base, st$knownservices[ks_k]));

		return;
		}

	for ( sw_k in st$software )
		for ( ks_k in st$knownservices )
			{
			local out = add_sw_fields(base_out(st, reason, "software_knownservices"), st$base, st$software[sw_k]);
			out = add_ks_fields(out, st$base, st$knownservices[ks_k]);
			Log::write(LOG, out);
			}
	}

function unindex_state(st: JoinState)
	{
	for ( ip in ips_of(st$base) )
		{
		if ( ip !in by_ip )
			next;

		local b = by_ip[ip];

		if ( ! b?$keys )
			next;

		local keys = b$keys;

		if ( st$join_key in keys )
			delete keys[st$join_key];

		if ( |keys| == 0 )
			delete b$keys;
		else
			b$keys = keys;

		if ( ! b?$keys && ! b?$software && ! b?$knownservices )
			delete by_ip[ip];
		else
			by_ip[ip] = b;
		}
	}

function finish_state(st: JoinState, reason: string)
	{
	flush_value(st, reason);
	unindex_state(st);
	}

function flush_state(key: string, reason: string)
	{
	if ( key !in states )
		return;

	local st = states[key];

	finish_state(st, reason);
	delete states[key];
	}

function expire_state(t: table[string] of JoinState, key: string): interval
	{
	if ( key !in t )
		return 0secs;

	finish_state(t[key], "quiet_timeout");

	return 0secs;
	}

function attach_cached(key: string)
	{
	if ( key !in states )
		return;

	for ( ip in ips_of(states[key]$base) )
		{
		if ( ip !in by_ip )
			next;

		local b = by_ip[ip];

		if ( b?$software )
			for ( sw_k in b$software )
				add_sw_to_state(key, b$software[sw_k]);

		if ( b?$knownservices )
			for ( ks_k in b$knownservices )
				add_ks_to_state(key, b$knownservices[ks_k]);
		}
	}

function remember_sw(host: addr, rec: Software::Info)
	{
	local b: HostBucket = [];

	if ( host in by_ip )
		b = by_ip[host];

	local m: table[string] of Software::Info = table();

	if ( b?$software )
		m = b$software;

	m[software_key(rec)] = rec;
	b$software = m;
	by_ip[host] = b;

	if ( b?$keys )
		for ( key in b$keys )
			add_sw_to_state(key, rec);
	}

function remember_ks(host: addr, rec: Known::ServicesInfo)
	{
	local b: HostBucket = [];

	if ( host in by_ip )
		b = by_ip[host];

	local m: table[string] of Known::ServicesInfo = table();

	if ( b?$knownservices )
		m = b$knownservices;

	m[knownservices_key(rec)] = rec;
	b$knownservices = m;
	by_ip[host] = b;

	if ( b?$keys )
		for ( key in b$keys )
			add_ks_to_state(key, rec);
	}

event AssetsJoin::join_ready(rec: AssetsJoin::JoinRec)
	{
	if ( ! AssetsCommon::is_aggregator() )
		return;

	local key = join_key_for(rec);
	local now = network_time();

	if ( key in states )
		flush_state(key, "duplicate_join_key");

	local st: JoinState = [
		$join_key=key,
		$base=rec,
		$created_ts=now,
		$last_update_ts=now
	];

	states[key] = st;

	for ( ip in ips_of(rec) )
		{
		local b: HostBucket = [];

		if ( ip in by_ip )
			b = by_ip[ip];

		local keys: set[string] = set();

		if ( b?$keys )
			keys = b$keys;

		add keys[key];
		b$keys = keys;

		by_ip[ip] = b;
		}

	attach_cached(key);
	}

event software_sync(host: addr, rec: Software::Info)
	{
	if ( AssetsCommon::is_aggregator() )
		remember_sw(host, rec);
	}

event knownservices_sync(host: addr, rec: Known::ServicesInfo)
	{
	if ( AssetsCommon::is_aggregator() )
		remember_ks(host, rec);
	}

event Software::log_software(rec: Software::Info)
	{
	if ( ! rec?$host )
		return;

	if ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::MANAGER )
		Cluster::publish(Cluster::manager_topic, software_sync, rec$host, rec);
	else
		remember_sw(rec$host, rec);
	}

event Known::log_known_services(rec: Known::ServicesInfo)
	{
	if ( ! rec?$host )
		return;

	if ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::MANAGER )
		Cluster::publish(Cluster::manager_topic, knownservices_sync, rec$host, rec);
	else
		remember_ks(rec$host, rec);
	}

event zeek_done()
	{
	if ( ! AssetsCommon::is_aggregator() )
		return;

	local keys: set[string] = set();

	for ( key in states )
		add keys[key];

	for ( key in keys )
		flush_state(key, "zeek_done");
	}
