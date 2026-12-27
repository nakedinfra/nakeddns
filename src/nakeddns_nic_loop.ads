------------------------------------------------------------------------------
--  NakedDNS_NIC_Loop — Zero-Heap Bare-Metal Packet Dispatcher              --
--  License: Apache-2.0 | SPARK_Mode => On | Zero Heap                      --
--                                                                          --
--  Plugs directly into virtio-net, Intel e1000, or a NakedHyper guest      --
--  RX/TX ring. Reuses NakedCore L2-L4 (ARP, ICMP, IPv4, UDP) directly.     --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces; use Interfaces;
with NakedCore;
with NakedCore.Networking;     use NakedCore.Networking;
with NakedCore.Networking.ARP; use NakedCore.Networking.ARP;
with NakedDNS_Store;
with NakedDNS_Server;

package NakedDNS_NIC_Loop is

   type Loop_Stats is record
      Frames_Rx     : Unsigned_64 := 0;
      ARP_Replies   : Unsigned_64 := 0;
      ICMP_Replies  : Unsigned_64 := 0;
      DNS_Replies   : Unsigned_64 := 0;
      Dropped       : Unsigned_64 := 0;
      TTL_Reaped    : Unsigned_64 := 0;
   end record;

   type NIC_Engine is record
      Cfg           : Static_IPv4_Config          := (others => <>);
      ARP_State     : ARP_Table                   := (others => <>);
      DNS           : NakedDNS_Server.DNS_Server  := (others => <>);
      Last_Reap_Sec : Unsigned_64                 := 0;
      Stats         : Loop_Stats                  := (others => <>);
      Initialized   : Boolean                     := False;
   end record;

   procedure Init
     (Eng       : out NIC_Engine;
      Cfg       : Static_IPv4_Config;
      RL_Burst  : Positive := 64;
      RL_Refill : Positive := 32;
      Status    : out NakedCore.Status_Code);

   --  Process one received Ethernet II frame and optionally emit a reply frame.
   procedure Process_RX_Frame
     (Eng       : in out NIC_Engine;
      Store     : in out NakedDNS_Store.Record_Store;
      In_Frame  : Frame_Buffer;
      In_Len    : Frame_Length;
      Now_Sec   : Unsigned_64;
      Out_Frame : out Frame_Buffer;
      Out_Len   : out Frame_Length;
      Has_Reply : out Boolean);

   --  Periodic housekeeping tick: sweeps expired DNS records and reclaims
   --  empty Chunk_Slab chunks back to 0 bytes (at most once per second).
   procedure Tick
     (Eng     : in out NIC_Engine;
      Store   : in out NakedDNS_Store.Record_Store;
      Now_Sec : Unsigned_64);

end NakedDNS_NIC_Loop;
