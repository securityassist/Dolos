# Lab tweaks on top of Zeek's default `local` policy.

# JSON logs: easier to normalize to ASIM in the telemetry pipeline.
redef LogAscii::use_json = T;

# Log the attacker's own address as "local" so conn_state / direction fields make sense.
redef Site::local_nets += { 10.66.2.0/24 };

# Scans leave many half-open connections. Expire them quickly so they show up in conn.log
# within seconds of a run, instead of after the 5-minute default.
redef tcp_attempt_delay = 2 sec;
redef tcp_inactivity_timeout = 30 sec;
redef icmp_inactivity_timeout = 5 sec;
redef udp_inactivity_timeout = 10 sec;

# --- Dolos: Sun RPC calls to the portmapper and the NFS mount daemon (rpc.log) ---------
# Zeek ships analyzers for both but attaches them to no port. With them on, each call is one
# rpc.log line: the program, procedure and answer. MOUNT procedure 5 (EXPORT) is what
# `showmount -e` and nmap's nfs-showmount ask: which directories this server exports.
module DolosRPC;

export {
	redef enum Log::ID += { LOG };

	type Info: record {
		ts: time &log;
		uid: string &log;
		id: conn_id &log;
		program: count &log;
		program_name: string &log;
		version: count &log;
		procedure: count &log;
		procedure_name: string &log;
		status: string &log;
	};
}

const programs: table[count] of string = {
	[100000] = "portmapper", [100003] = "nfs", [100005] = "mount",
} &default = "other";

const procedures: table[count, count] of string = {
	[100000, 0] = "NULL", [100000, 3] = "GETPORT", [100000, 4] = "DUMP",
	[100005, 0] = "NULL", [100005, 1] = "MNT", [100005, 2] = "DUMP", [100005, 3] = "UMNT",
	[100005, 4] = "UMNTALL", [100005, 5] = "EXPORT",
} &default = "other";

const mount_ports: set[port] = { 635/tcp, 635/udp, 2049/tcp, 2049/udp, 20048/tcp, 20048/udp };

event zeek_init()
	{
	Log::create_stream(DolosRPC::LOG, [$columns=Info, $path="rpc"]);
	Analyzer::register_for_ports(Analyzer::ANALYZER_PORTMAPPER, set(111/tcp, 111/udp));
	Analyzer::register_for_ports(Analyzer::ANALYZER_MOUNT, mount_ports);
	}

# A mount daemon on a port the portmapper hands out: decode that connection too.
event pm_request_getport(r: connection, pr: pm_port_request, p: port)
	{
	if ( pr$program == 100005 )
		Analyzer::schedule_analyzer(r$id$orig_h, r$id$resp_h, p, Analyzer::ANALYZER_MOUNT, 5 min);
	}

event pm_request_dump(r: connection, m: pm_mappings)
	{
	for ( i in m )
		if ( m[i]$program == 100005 )
			Analyzer::schedule_analyzer(r$id$orig_h, r$id$resp_h, m[i]$p, Analyzer::ANALYZER_MOUNT, 5 min);
	}

event rpc_dialogue(c: connection, prog: count, ver: count, proc: count, status: rpc_status,
                   start_time: time, call_len: count, reply_len: count)
	{
	if ( prog !in programs )
		return;
	Log::write(DolosRPC::LOG, [$ts=start_time, $uid=c$uid, $id=c$id, $program=prog,
	                           $program_name=programs[prog], $version=ver, $procedure=proc,
	                           $procedure_name=procedures[prog, proc], $status=cat(status)]);
	}

module GLOBAL;
