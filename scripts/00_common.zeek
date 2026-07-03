@load base/frameworks/cluster
@load base/utils/strings

module AssetsCommon;

export {
	global normalize_mac: function(mac: string): string;
	global useful_mac: function(mac: string): bool;
	global useful_ip: function(ip: addr): bool;
	global is_aggregator: function(): bool;
	global addr_relation: function(left_present: bool, left: addr, left_missing: string,
	                               right_present: bool, right: addr, right_missing: string): string;
	global mac_relation: function(left_present: bool, left: string, left_missing: string,
	                              right_present: bool, right: string, right_missing: string): string;
}

function normalize_mac(mac: string): string
	{
	return to_lower(mac);
	}

function useful_mac(mac: string): bool
	{
	local m = normalize_mac(mac);
	return m != "" && m != "00:00:00:00:00:00" && m != "ff:ff:ff:ff:ff:ff";
	}

function useful_ip(ip: addr): bool
	{
	return ip != 0.0.0.0 && ip != 255.255.255.255;
	}

function is_aggregator(): bool
	{
	return ! Cluster::is_enabled() || Cluster::local_node_type() == Cluster::MANAGER;
	}

function addr_relation(left_present: bool, left: addr, left_missing: string,
                       right_present: bool, right: addr, right_missing: string): string
	{
	if ( ! left_present && ! right_present )
		return "both_missing";

	if ( ! left_present )
		return left_missing;

	if ( ! right_present )
		return right_missing;

	if ( left == right )
		return "match";

	return "mismatch";
	}

function mac_relation(left_present: bool, left: string, left_missing: string,
                      right_present: bool, right: string, right_missing: string): string
	{
	if ( ! left_present && ! right_present )
		return "both_missing";

	if ( ! left_present )
		return left_missing;

	if ( ! right_present )
		return right_missing;

	if ( normalize_mac(left) == normalize_mac(right) )
		return "match";

	return "mismatch";
	}

