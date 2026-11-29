@load base/frameworks/notice
@load base/protocols/modbus
@load policy/tuning/json-logs

redef ignore_checksums = T;

module RogueModbusDetect;

export {
    redef enum Notice::Type += {
        ## Raised when an unauthorized IP sends a Modbus request
        Unauthorized_Modbus_Client
    };

    ## Authorized HMI IPs allowed to send Modbus requests to the PLC
    const authorized_clients: set[addr] = {
        192.168.2.20
    } &redef;
}

event modbus_message(c: connection, headers: ModbusHeaders, is_orig: bool) {
    # Only inspect client-to-PLC requests, not PLC responses
    if ( ! is_orig )
        return;

    local src_ip = c$id$orig_h;
    local dst_ip = c$id$resp_h;

    if ( src_ip !in authorized_clients ) {
        local func_name = Modbus::function_codes[headers$function_code];
        NOTICE([
            $note=Unauthorized_Modbus_Client,
            $conn=c,
            $msg=fmt("Rogue Modbus Device Detected: %s sent %s to PLC %s", src_ip, func_name, dst_ip),
            $identifier=cat(c$uid, headers$function_code)
        ]);
    }
}
