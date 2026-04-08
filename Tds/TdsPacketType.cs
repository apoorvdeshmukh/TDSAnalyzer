namespace TDSAnalyzer.Tds;

/// <summary>
/// TDS packet types (header Type field) as defined by the MS-TDS protocol specification
/// and the SqlClient TdsEnums (MT_* constants).
/// Reference: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/9b4a463c-2634-4a4b-ac35-bebfff2fb0f7
/// Reference: https://github.com/dotnet/SqlClient — TdsEnums.cs
/// </summary>
public enum TdsPacketType : byte
{
    SqlBatch = 0x01,                // MT_SQL — SQL command batch
    PreTds7Login = 0x02,            // MT_LOGIN — Login message for pre-7.0
    RpcRequest = 0x03,              // MT_RPC — Remote procedure call
    TabularResult = 0x04,           // MT_TOKENS — Table response data stream
    Binary = 0x05,                  // MT_BINARY — Unformatted binary response data (unused)
    Attention = 0x06,               // MT_ATTN — Attention (break) signal
    BulkLoad = 0x07,                // MT_BULK — Bulk load data
    FederatedAuthToken = 0x08,      // MT_FEDAUTH — Federated authentication token
    Close = 0x09,                   // MT_CLOSE — Close subchannel (unused)
    Error = 0x0A,                   // MT_ERROR — Protocol error detected (unused)
    Ack = 0x0B,                     // MT_ACK — Protocol acknowledgement (unused)
    Echo = 0x0C,                    // MT_ECHO — Echo data (unused)
    Logout = 0x0D,                  // MT_LOGOUT — Logout message (unused)
    TransactionManagerRequest = 0x0E, // MT_TRANS — Transaction Manager Interface
    OleDb = 0x0F,                   // MT_OLEDB (unused)
    Login7 = 0x10,                  // MT_LOGIN7 — Login message for 7.0 or later
    Sspi = 0x11,                    // MT_SSPI — SSPI message
    PreLogin = 0x12,                // MT_PRELOGIN — Pre-login handshake
    Unknown = 0xFF
}

public static class TdsPacketTypeExtensions
{
    public static string GetName(byte typeByte) =>
        typeByte switch
        {
            0x01 => "SQL Batch",
            0x02 => "Pre-TDS7 Login",
            0x03 => "RPC Request",
            0x04 => "Tabular Result",
            0x05 => "Binary (unused)",
            0x06 => "Attention",
            0x07 => "Bulk Load",
            0x08 => "Federated Auth Token",
            0x09 => "Close (unused)",
            0x0A => "Error (unused)",
            0x0B => "Ack (unused)",
            0x0C => "Echo (unused)",
            0x0D => "Logout (unused)",
            0x0E => "Transaction Manager Request",
            0x0F => "OleDb (unused)",
            0x10 => "Login7",
            0x11 => "SSPI",
            0x12 => "PreLogin",
            _ => $"Unknown (0x{typeByte:X2})"
        };
}
