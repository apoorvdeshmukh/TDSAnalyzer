namespace TDSAnalyzer.Tds;

/// <summary>
/// TDS packet types as defined by the TDS protocol specification.
/// </summary>
public enum TdsPacketType : byte
{
    SqlBatch = 0x01,
    PreTds7Login = 0x02,
    RpcRequest = 0x03,
    TabularResult = 0x04,
    Attention = 0x06,
    BulkLoad = 0x07,
    TransactionManagerRequest = 0x0E,
    Login7 = 0x10,
    Sspi = 0x11,
    PreLogin = 0x12,
    FederatedAuthToken = 0x14,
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
            0x06 => "Attention",
            0x07 => "Bulk Load",
            0x0E => "Transaction Manager Request",
            0x10 => "Login7",
            0x11 => "SSPI",
            0x12 => "PreLogin",
            0x14 => "Federated Authentication Token",
            _ => "Unknown"
        };
}
