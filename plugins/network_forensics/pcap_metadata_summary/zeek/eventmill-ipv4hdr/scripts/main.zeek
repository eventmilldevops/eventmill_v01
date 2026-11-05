##! EventMill IPv4/TCP header capture.
##!
##! Writes the leading frame bytes of every IPv4 packet whose header could
##! carry an anomaly to ipv4_header.log: IP options (IHL > 5), LAND,
##! martian sources, odd TCP flag sets, SYN with data, a short TCP data
##! offset and TCP port 0. EventMill's Python engine
##! (header_anomalies.py) applies the actual rules to these bytes, so the
##! Zeek path and the scapy/dpkt paths share one rule set.
##!
##! A "summary" row is written at zeek_done. Its presence proves the script
##! ran over the whole capture; a missing log means header anomalies were
##! not observable, never that none occurred.
##!
##! Not observable here: non-first IP fragments and the IP reserved bit on
##! packets that match none of the conditions below.

module EventMillIPHdr;

export {
	redef enum Log::ID += { LOG };

	## Leading frame bytes kept per selected packet. Covers L2, a 60-byte
	## IP header and a 60-byte TCP header. A header window, not sampling.
	const max_bytes = 512 &redef;

	type Info: record {
		ts: time &log;
		## "pkt" for a selected packet, "summary" for the zeek_done row.
		kind: string &log;
		src: addr &log &optional;
		dst: addr &log &optional;
		proto: count &log &optional;
		sport: count &log &optional;
		dport: count &log &optional;
		## IP header length in bytes.
		ihl: count &log &optional;
		tcp_flags: count &log &optional;
		caplen: count &log &optional;
		## Frame bytes from the link layer, hex encoded.
		pkt_hex: string &log &optional;
		packets_seen: count &log &optional;
		packets_logged: count &log &optional;
	};
}

global packets_seen: count = 0;
global packets_logged: count = 0;

const martian_nets: set[subnet] = { 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/3 };

event zeek_init()
	{
	Log::create_stream(EventMillIPHdr::LOG, [$columns=Info, $path="ipv4_header"]);
	}

function selected(p: raw_pkt_hdr): bool
	{
	local ip = p$ip;

	if ( ip$hl > 20 || ip$src == ip$dst || ip$src in martian_nets )
		return T;

	if ( p?$tcp )
		{
		# FIN=1 SYN=2 RST=4 PSH=8 ACK=16 URG=32
		local f = p$tcp$flags & 63;
		if ( f == 0 )
			return T;
		if ( (f & 41) == 41 )   # FIN+PSH+URG (XMAS)
			return T;
		if ( (f & 3) == 3 || (f & 6) == 6 || (f & 5) == 5 )
			return T;
		if ( (f & 18) == 2 && p$tcp$dl > 0 )   # SYN without ACK, with data
			return T;
		if ( p$tcp$hl < 20 )
			return T;
		if ( p$tcp$sport == 0/tcp || p$tcp$dport == 0/tcp )
			return T;
		}

	return F;
	}

event raw_packet(p: raw_pkt_hdr)
	{
	if ( ! p?$ip )
		return;

	++packets_seen;
	if ( ! selected(p) )
		return;
	++packets_logged;

	local pkt = get_current_packet();
	local data = pkt$data;
	if ( |data| > max_bytes )
		data = data[0:max_bytes];

	local rec = Info($ts=network_time(), $kind="pkt", $src=p$ip$src,
	                 $dst=p$ip$dst, $proto=p$ip$p, $ihl=p$ip$hl,
	                 $caplen=pkt$caplen, $pkt_hex=bytestring_to_hexstr(data));
	if ( p?$tcp )
		{
		rec$sport = port_to_count(p$tcp$sport);
		rec$dport = port_to_count(p$tcp$dport);
		rec$tcp_flags = p$tcp$flags;
		}
	else if ( p?$udp )
		{
		rec$sport = port_to_count(p$udp$sport);
		rec$dport = port_to_count(p$udp$dport);
		}

	Log::write(EventMillIPHdr::LOG, rec);
	}

event zeek_done()
	{
	Log::write(EventMillIPHdr::LOG, Info($ts=network_time(), $kind="summary",
	           $packets_seen=packets_seen, $packets_logged=packets_logged));
	}
