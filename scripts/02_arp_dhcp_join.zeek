# Stage 1: join custom ARP observations and Zeek DHCP records by normalized MAC.
@load base/frameworks/cluster
@load base/protocols/dhcp
@load base/utils/strings
@load policy/protocols/dhcp/software
@load ./00_common

module AssetsJoin;

export {
	redef enum Log::ID += { JOIN_LOG };

	const cache_expire = 300secs &redef;

	# Base identity record written to arp_dhcp_join_stage1.log.
	type JoinRec: record {
		middle_ts: time &log;
		mac_key: string &log;
		arp_assign_ip_relation: string &log;
		arp_client_ip_relation: string &log;
		arp_requested_ip_relation: string &log;
		assign_client_ip_relation: string &log;
		assign_requested_ip_relation: string &log;
		client_requested_ip_relation: string &log;

		arp_assign_mac_relation: string &log;
		arp_chaddr_mac_relation: string &log;
		assign_chaddr_mac_relation: string &log;

		dhcp_client_addr: addr &log &optional;
		dhcp_assigned_addr: addr &log &optional;
		dhcp_server_addr: addr &log &optional;
		dhcp_client_port: port &log &optional;
		dhcp_server_port: port &log &optional;
		dhcp_mac: string &log &optional;
		dhcp_host_name: string &log &optional;
		dhcp_client_fqdn: string &log &optional;
		dhcp_domain: string &log &optional;
		dhcp_requested_addr: addr &log &optional;
		dhcp_lease_time: interval &log &optional;
		dhcp_client_message: string &log &optional;
		dhcp_server_message: string &log &optional;
		dhcp_msg_types: vector of string &log &optional;
		dhcp_duration: interval &log &optional;
		dhcp_client_chaddr: string &log &optional;
		dhcp_last_message_ts: time &log &optional;
		dhcp_client_software: string &log &optional;
		dhcp_server_software: string &log &optional;
		dhcp_uids: set[string] &log &optional;
		dhcp_ts: time &log &optional;

		arp_ts: time &log &optional;
		arp_orig_h: addr &log &optional;
		arp_orig_mac: string &log &optional;
		arp_resp_h: addr &log &optional;
		arp_direction: string &log &optional;
	};

	global arp_t: table[string] of ARP::Info &create_expire=cache_expire;
	global dhcp_t: table[string] of DHCP::Info &create_expire=cache_expire;

	global arp_sync: event(k: string, v: ARP::Info);
	global join_ready: event(rec: JoinRec);

	global try_join: function(mac: string): AssetsJoin::JoinRec;
}

event zeek_init()
	{
	Log::create_stream(JOIN_LOG, Log::Stream(
		$columns=JoinRec,
		$ev=join_ready,
		$path="arp_dhcp_join_stage1"));
	}

function try_join(mac: string): AssetsJoin::JoinRec
	{
	local a = arp_t[mac];
	local d = dhcp_t[mac];

	local arp_ip_present: bool = a?$orig_h;
	local arp_ip = 0.0.0.0;
	if ( arp_ip_present )
		arp_ip = a$orig_h;

	local assign_ip_present: bool = d?$assigned_addr;
	local assign_ip = 0.0.0.0;
	if ( assign_ip_present )
		assign_ip = d$assigned_addr;

	local client_ip_present: bool = d?$client_addr;
	local client_ip = 0.0.0.0;
	if ( client_ip_present )
		client_ip = d$client_addr;

	local requested_ip_present: bool = d?$requested_addr;
	local requested_ip = 0.0.0.0;
	if ( requested_ip_present )
		requested_ip = d$requested_addr;

	local chaddr_mac_present: bool = d?$client_chaddr;
	local chaddr_mac = "";
	if ( chaddr_mac_present )
		chaddr_mac = d$client_chaddr;

	local rec: AssetsJoin::JoinRec = [
		$middle_ts=network_time(),
		$mac_key=mac,
		$arp_assign_ip_relation=AssetsCommon::addr_relation(arp_ip_present, arp_ip, "arp_missing",
		                                           assign_ip_present, assign_ip, "assign_missing"),
		$arp_client_ip_relation=AssetsCommon::addr_relation(arp_ip_present, arp_ip, "arp_missing",
		                                           client_ip_present, client_ip, "client_missing"),
		$arp_requested_ip_relation=AssetsCommon::addr_relation(arp_ip_present, arp_ip, "arp_missing",
		                                              requested_ip_present, requested_ip, "requested_missing"),
		$assign_client_ip_relation=AssetsCommon::addr_relation(assign_ip_present, assign_ip, "assign_missing",
		                                              client_ip_present, client_ip, "client_missing"),
		$assign_requested_ip_relation=AssetsCommon::addr_relation(assign_ip_present, assign_ip, "assign_missing",
		                                                 requested_ip_present, requested_ip, "requested_missing"),
		$client_requested_ip_relation=AssetsCommon::addr_relation(client_ip_present, client_ip, "client_missing",
		                                                 requested_ip_present, requested_ip, "requested_missing"),
		$arp_assign_mac_relation="match",
		$arp_chaddr_mac_relation=AssetsCommon::mac_relation(T, mac, "arp_missing",
		                                           chaddr_mac_present, chaddr_mac, "chaddr_missing"),
		$assign_chaddr_mac_relation=AssetsCommon::mac_relation(T, mac, "assign_missing",
		                                              chaddr_mac_present, chaddr_mac, "chaddr_missing")
	];

	if ( d?$client_addr )
		rec$dhcp_client_addr = d$client_addr;
	if ( d?$assigned_addr )
		rec$dhcp_assigned_addr = d$assigned_addr;
	if ( d?$server_addr )
		rec$dhcp_server_addr = d$server_addr;
	if ( d?$client_port )
		rec$dhcp_client_port = d$client_port;
	if ( d?$server_port )
		rec$dhcp_server_port = d$server_port;
	rec$dhcp_mac = mac;
	if ( d?$host_name )
		rec$dhcp_host_name = d$host_name;
	if ( d?$client_fqdn )
		rec$dhcp_client_fqdn = d$client_fqdn;
	if ( d?$domain )
		rec$dhcp_domain = d$domain;
	if ( d?$requested_addr )
		rec$dhcp_requested_addr = d$requested_addr;
	if ( d?$lease_time )
		rec$dhcp_lease_time = d$lease_time;
	if ( d?$client_message )
		rec$dhcp_client_message = d$client_message;
	if ( d?$server_message )
		rec$dhcp_server_message = d$server_message;
	if ( d?$msg_types )
		rec$dhcp_msg_types = d$msg_types;
	if ( d?$duration )
		rec$dhcp_duration = d$duration;
	if ( d?$client_chaddr )
		rec$dhcp_client_chaddr = d$client_chaddr;
	if ( d?$last_message_ts )
		rec$dhcp_last_message_ts = d$last_message_ts;
	if ( d?$client_software )
		rec$dhcp_client_software = d$client_software;
	if ( d?$server_software )
		rec$dhcp_server_software = d$server_software;
	if ( d?$uids )
		rec$dhcp_uids = d$uids;
	if ( d?$ts )
		rec$dhcp_ts = d$ts;

	if ( a?$ts )
		rec$arp_ts = a$ts;
	if ( a?$orig_h )
		rec$arp_orig_h = a$orig_h;
	rec$arp_orig_mac = mac;
	if ( a?$resp_h )
		rec$arp_resp_h = a$resp_h;
	if ( a?$direction )
		rec$arp_direction = a$direction;

	return rec;
	}

event join_ready(rec: JoinRec)
	{
	}

function remember_arp(mac: string, rec: ARP::Info)
	{
	# Keep state writes on standalone or cluster manager nodes.
	if ( ! AssetsCommon::is_aggregator() )
		return;

	arp_t[mac] = rec;

	if ( mac !in dhcp_t )
		return;

	local join_rec = try_join(mac);
	Log::write(JOIN_LOG, join_rec);
	}

event arp_sync(k: string, v: ARP::Info)
	{
	remember_arp(k, v);
	}

event ARP::log_arp(rec: ARP::Info)
	{
	if ( ! AssetsCommon::useful_ip(rec$orig_h) )
		return;

	local key = AssetsCommon::normalize_mac(rec$orig_mac);

	if ( ! AssetsCommon::useful_mac(key) )
		return;

	local a = rec;
	a$orig_mac = key;

	if ( Cluster::is_enabled() && Cluster::local_node_type() != Cluster::MANAGER )
		Cluster::publish(Cluster::manager_topic, arp_sync, key, a);
	else
		remember_arp(key, a);
	}

event DHCP::log_dhcp(rec: DHCP::Info)
	{
	if ( ! rec?$mac )
		return;

	local mac = AssetsCommon::normalize_mac(rec$mac);

	if ( ! AssetsCommon::useful_mac(mac) )
		return;

	local d = rec;
	d$mac = mac;

	if ( d?$client_chaddr )
		d$client_chaddr = AssetsCommon::normalize_mac(d$client_chaddr);

	# Defensive guard for non-standard cluster execution paths.
	if ( ! AssetsCommon::is_aggregator() )
		return;

	dhcp_t[mac] = d;

	if ( mac !in arp_t )
		return;

	local join_rec = try_join(mac);
	Log::write(JOIN_LOG, join_rec);
	}
