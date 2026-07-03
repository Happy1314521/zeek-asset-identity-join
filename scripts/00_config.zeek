# Optional Zeek policy loads that add asset context fields.
@load policy/protocols/dhcp/sub-opts.zeek 
@load policy/protocols/dhcp/software.zeek

@load policy/protocols/conn/mac-logging.zeek 

@load policy/protocols/conn/vlan-logging.zeek

@load policy/protocols/conn/community-id-logging.zeek

@load base/protocols/ssl/files.zeek

redef SSL::log_include_server_certificate_subject_issuer = T;
