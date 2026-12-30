"""SS7 / MAP constants. Opcodes, parameter tags, error codes, subsystem numbers."""

# --- SCCP ---
SCCP_MSGTYPE_UDT  = 0x09
SCCP_MSGTYPE_XUDT = 0x11
SCCP_MSGTYPE_LUDT = 0x13

# Address indicator bits (Q.713 3.4.1)
ADDR_IND_PC  = 0x01
ADDR_IND_SSN = 0x02
ADDR_IND_GT  = 0x04

# Global Title Indicator values (Q.713 3.4.2.2)
GTI_NONE           = 0x00
GTI_TT_NP_ES_NAI_1 = 0x01   # old NAI semantics
GTI_TT_ONLY        = 0x02
GTI_TT_NP_ES       = 0x03
GTI_TT_NP_ES_NAI   = 0x04   # the one everyone actually uses

# Subsystem numbers
SSN_SCCP_MGMT = 1
SSN_ISUP      = 3
SSN_TC_TEST   = 4
SSN_HLR       = 6
SSN_VLR       = 7
SSN_MSC       = 8
SSN_EIR       = 9
SSN_AUC       = 10
SSN_SCF       = 12
SSN_SMSSC     = 20   # SMS switching centre

# --- TCAP tags ---
TCAP_BEGIN    = 0x62
TCAP_END      = 0x64
TCAP_CONTINUE = 0x65
TCAP_ABORT    = 0x67
TAG_OTID          = 0x48
TAG_P_CANCEL      = 0x49
TAG_DTID          = 0x4A
TAG_DIALOGUE      = 0x6B
TAG_COMPONENT     = 0x6C
TAG_COMP_INVOKE   = 0xA1
TAG_COMP_RESULT   = 0xA2
TAG_COMP_ERROR    = 0xA3
TAG_COMP_REJECT   = 0xA4

# MAP dialogue OID: 0.4.0.0.1.0.17.1
MAP_DIALOGUE_OID = bytes([0x04, 0x00, 0x00, 0x01, 0x00, 0x11, 0x01])

# --- MAP operation codes (3GPP TS 29.002) ---
OP_UPDATE_LOCATION              = 2
OP_CANCEL_LOCATION              = 3
OP_SEND_IDENTIFICATION          = 5
OP_UPDATE_GPRS_LOCATION         = 23
OP_SEND_ROUTING_INFO_FOR_GPRS   = 24
OP_SEND_ROUTING_INFO            = 29
OP_MT_FORWARD_SM                = 44
OP_SEND_ROUTING_INFO_FOR_SM     = 45
OP_MO_FORWARD_SM                = 46
OP_REPORT_SM_DELIVERY_STATUS    = 47
OP_NOTE_SUBSCRIBER_PRESENT      = 55
OP_SEND_AUTH_INFO               = 56
OP_READY_FOR_SM                 = 66
OP_ALERT_SERVICE_CENTRE         = 70
OP_ALERT_SERVICE_CENTRE_WO      = 71
OP_INFORM_SERVICE_CENTRE        = 29   # alias in some stacks
OP_ACTIVATE_SS                  = 11
OP_INSERT_SUBSCRIBER_DATA       = 7

OP_NAMES = {
    OP_UPDATE_LOCATION: "updateLocation",
    OP_CANCEL_LOCATION: "cancelLocation",
    OP_SEND_IDENTIFICATION: "sendIdentification",
    OP_UPDATE_GPRS_LOCATION: "updateGprsLocation",
    OP_SEND_ROUTING_INFO_FOR_GPRS: "sendRoutingInfoForGprs",
    OP_SEND_ROUTING_INFO: "sendRoutingInfo",
    OP_MT_FORWARD_SM: "mt-ForwardSM",
    OP_SEND_ROUTING_INFO_FOR_SM: "sendRoutingInfoForSM",
    OP_MO_FORWARD_SM: "mo-ForwardSM",
    OP_REPORT_SM_DELIVERY_STATUS: "reportSM-DeliveryStatus",
    OP_NOTE_SUBSCRIBER_PRESENT: "noteSubscriberPresent",
    OP_SEND_AUTH_INFO: "sendAuthenticationInfo",
    OP_READY_FOR_SM: "readyForSM",
    OP_ALERT_SERVICE_CENTRE: "alertServiceCentre",
    OP_ALERT_SERVICE_CENTRE_WO: "alertServiceCentreWithoutResult",
    OP_ACTIVATE_SS: "activateSS",
    OP_INSERT_SUBSCRIBER_DATA: "insertSubscriberData",
}


def opcode_name(op) -> str:
    return OP_NAMES.get(op, f"unknown({op})")


# --- MAP parameter tags ---
P_IMSI              = 0x04
P_TMSI              = 0x05
P_MSISDN            = 0x80
P_SM_RP_DA          = 0x80
P_SM_RP_OA          = 0x81
P_SM_RP_UI          = 0x82
P_SM_RP_PRI         = 0x81
P_SERVICE_CENTRE    = 0x83
P_MMS               = 0x84
P_SM_RP_MTI         = 0x86
P_SM_RP_SMEA        = 0x87
P_MORE_MESSAGES     = 0x88
P_LMSI              = 0x81
P_NUMBER_OF_PWDS    = 0x80
P_CIPHERING_ALG     = 0x81
P_AUTH_SET          = 0x82
P_Kc                = 0x83
P_SRES              = 0x84
P_MSC_NUMBER        = 0x85
P_LMSI_ID           = 0x86
P_ROAMING_NUMBER    = 0x88

# --- MAP errors ---
E_UNKNOWN_SUBSCRIBER     = 1
E_UNKNOWN_MSC            = 2
E_UNIDENTIFIED_SUBSCRIBER = 5
E_ABSENT_SUBSCRIBER      = 6
E_SYSTEM_FAILURE         = 34
E_DATA_MISSING           = 35
E_UNEXPECTED_DATA        = 36
E_FACILITY_NOT_SUPPORTED = 21

ERROR_NAMES = {
    E_UNKNOWN_SUBSCRIBER: "unknownSubscriber",
    E_UNKNOWN_MSC: "unknownMSC",
    E_ABSENT_SUBSCRIBER: "absentSubscriber",
    E_SYSTEM_FAILURE: "systemFailure",
    E_FACILITY_NOT_SUPPORTED: "facilityNotSupported",
}