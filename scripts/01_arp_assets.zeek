@load ./00_common

module ARP;

export {
	redef enum Log::ID += {LOG};
	type Info: record {
		ts:                   time      &log;
		orig_h:               addr      &log;
		orig_mac:             string    &log;
		resp_h:               addr      &log;
		direction:            string    &log;
	};

	global log_arp: event(rec: Info);
	global log_policy: Log::PolicyHook;
}

event zeek_init()
{
	Log::create_stream(LOG, Log::Stream(
		$columns =  Info,
		$ev = log_arp,
		$policy = log_policy,
		$path = "arp"));
}

event arp_request(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
{
	if ( ! AssetsCommon::useful_ip(SPA) || ! AssetsCommon::useful_mac(mac_src) )
		return;

	Log::write(LOG, Info(
		$ts = network_time(),
		$orig_h = SPA,
		$orig_mac = mac_src,
		$resp_h = TPA,
		$direction = "request"));
}

event arp_reply (mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
{
	if ( ! AssetsCommon::useful_ip(SPA) || ! AssetsCommon::useful_mac(mac_src) )
		return;

	Log::write(LOG, Info(
		$ts = network_time(),
		$orig_h = SPA,
		$orig_mac = mac_src,
		$resp_h = TPA,
		$direction = "reply"));
}
