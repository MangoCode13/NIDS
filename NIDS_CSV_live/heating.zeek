@load base/protocols/modbus
@load policy/tuning/json-logs
@load base/frameworks/notice
module Heating;
export {
    redef enum Notice::Type += { Marker_Write };
    redef enum Log::ID += { LOG };
    type Request: record {
        ts: time &log;
        uid: string &log;
        client: addr &log;
        target: addr &log;
        sport: count &log;
        fc: count &log;
        reg: count &log;
        value: count &log &optional;
    };
}

event zeek_init() {
    Log::create_stream(LOG, [$columns=Request, $path="heating"]);
    Log::set_buf(LOG, F);
    Log::set_buf(Notice::LOG, F);
}
event modbus_read_holding_registers_request(c: connection, headers: ModbusHeaders, start_address: count, quantity: count) {
    Log::write(LOG, [$ts=network_time(), $uid=c$uid, $client=c$id$orig_h, $target=c$id$resp_h,
                     $sport=port_to_count(c$id$orig_p), $fc=3, $reg=start_address]);

}
event modbus_write_single_register_request(c: connection, headers: ModbusHeaders, address: count, value: count) {
    Log::write(LOG, [$ts=network_time(), $uid=c$uid, $client=c$id$orig_h, $target=c$id$resp_h,
                     $sport=port_to_count(c$id$orig_p), $fc=6, $reg=address, $value=value]);
    if ( address == 30 )
        NOTICE([$note=Marker_Write, $conn=c, $msg="Write to the heating lab display marker",
                $sub=fmt("%d", value)]);
}
