------------------------------------------------------------------------------
--  NakedDNS_Server — Thin UDP :53 Glue Over NakedCore.Networking.UDP       --
--  License: Apache-2.0 | SPARK_Mode => On | Zero Heap                      --
--                                                                          --
--  L2-L4 parsing and frame construction stay in NakedCore:                 --
--    Ethernet.Parse_Frame -> IPv4.Parse_IPv4_Packet -> UDP.Parse_Datagram  --
--    -> RateLimit.Allow -> Wire.Parse_Query -> Store.Resolve               --
--    -> UDP.Build_Datagram_Frame                                           --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces; use Interfaces;
with NakedCore;
with NakedCore.Networking;     use NakedCore.Networking;
with NakedCore.Networking.UDP; use NakedCore.Networking.UDP;
with NakedDNS_Store;
with NakedDNS_RateLimit;

package NakedDNS_Server is

   DNS_Port : constant Port_Number := 53;

   type Server_Stats is record
      Queries_Rx    : Unsigned_64 := 0;
      Replies_Tx    : Unsigned_64 := 0;
      Hits          : Unsigned_64 := 0;
      NXDomains     : Unsigned_64 := 0;
      FormErrs      : Unsigned_64 := 0;
      Rate_Dropped  : Unsigned_64 := 0;
      Ignored       : Unsigned_64 := 0;
   end record;

   type DNS_Server is record
      Cfg       : Static_IPv4_Config              := (others => <>);
      UDP_State : UDP_Table                       := (others => <>);
      RL        : NakedDNS_RateLimit.Rate_Limiter := (others => <>);
      Stats     : Server_Stats                    := (others => <>);
      Bound     : Boolean                         := False;
   end record;

   procedure Init
     (Srv        : out DNS_Server;
      Cfg        : Static_IPv4_Config;
      RL_Burst   : Positive := 64;
      RL_Refill  : Positive := 32;
      Status     : out NakedCore.Status_Code);

   --  Handle one raw Ethernet II frame. If it is a valid IPv4/UDP packet
   --  addressed to local port 53 (and not rate-limited), builds the full
   --  reply Ethernet/IPv4/UDP frame into Out_Frame.
   procedure Handle_Frame
     (Srv       : in out DNS_Server;
      Store     : in out NakedDNS_Store.Record_Store;
      In_Frame  : Frame_Buffer;
      In_Len    : Frame_Length;
      Now_Sec   : Unsigned_64;
      Out_Frame : out Frame_Buffer;
      Out_Len   : out Frame_Length;
      Has_Reply : out Boolean);

end NakedDNS_Server;
