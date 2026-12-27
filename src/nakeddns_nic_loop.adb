------------------------------------------------------------------------------
--  NakedDNS_NIC_Loop — Implementation                                      --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with NakedCore.Networking.Ethernet;
with NakedCore.Networking.IPv4;

package body NakedDNS_NIC_Loop is

   use type NakedCore.Status_Code;
   use type NakedCore.Byte_Array;

   procedure Init
     (Eng       : out NIC_Engine;
      Cfg       : Static_IPv4_Config;
      RL_Burst  : Positive := 64;
      RL_Refill : Positive := 32;
      Status    : out NakedCore.Status_Code)
   is
   begin
      Eng.Cfg           := Cfg;
      Eng.ARP_State     := (others => <>);
      Eng.Last_Reap_Sec := 0;
      Eng.Stats         := (others => <>);
      Eng.Initialized   := False;
      NakedCore.Networking.ARP.Initialize (Eng.ARP_State);
      NakedDNS_Server.Init (Eng.DNS, Cfg, RL_Burst, RL_Refill, Status);
      Eng.Initialized := (Status = NakedCore.Status_OK);
   end Init;

   procedure Process_RX_Frame
     (Eng       : in out NIC_Engine;
      Store     : in out NakedDNS_Store.Record_Store;
      In_Frame  : Frame_Buffer;
      In_Len    : Frame_Length;
      Now_Sec   : Unsigned_64;
      Out_Frame : out Frame_Buffer;
      Out_Len   : out Frame_Length;
      Has_Reply : out Boolean)
   is
      Eth_Hdr : NakedCore.Networking.Ethernet.Ethernet_Header;
      IP_Hdr  : NakedCore.Networking.IPv4.IPv4_Header;
      Net_St  : NakedCore.Status_Code;
      Now_Ms  : constant NakedCore.Word_64 := NakedCore.Word_64 (Now_Sec * 1_000);
   begin
      Out_Frame := (others => 0);
      Out_Len   := 0;
      Has_Reply := False;

      if not Eng.Initialized then
         Eng.Stats.Dropped := Eng.Stats.Dropped + 1;
         return;
      end if;

      Eng.Stats.Frames_Rx := Eng.Stats.Frames_Rx + 1;

      NakedCore.Networking.Ethernet.Parse_Frame (In_Frame, In_Len, Eth_Hdr, Net_St);
      if Net_St /= NakedCore.Status_OK then
         Eng.Stats.Dropped := Eng.Stats.Dropped + 1;
         return;
      end if;

      --  1. ARP (RFC 826)
      if Eth_Hdr.EtherType = EtherType_ARP then
         Process_ARP_Frame
           (Tbl       => Eng.ARP_State,
            Cfg       => Eng.Cfg,
            Frame     => In_Frame,
            Frame_Len => In_Len,
            Now_Ms    => Now_Ms,
            Out_Frame => Out_Frame,
            Out_Len   => Out_Len,
            Has_Reply => Has_Reply,
            Status    => Net_St);
         if Has_Reply then
            Eng.Stats.ARP_Replies := Eng.Stats.ARP_Replies + 1;
         end if;
         return;
      end if;

      if Eth_Hdr.EtherType /= EtherType_IPv4 then
         Eng.Stats.Dropped := Eng.Stats.Dropped + 1;
         return;
      end if;

      --  2. ICMP Echo (ping)
      NakedCore.Networking.IPv4.Parse_IPv4_Packet (In_Frame, In_Len, IP_Hdr, Net_St);
      if Net_St /= NakedCore.Status_OK or else IP_Hdr.Dst_IP /= Eng.Cfg.Local_IP then
         Eng.Stats.Dropped := Eng.Stats.Dropped + 1;
         return;
      end if;

      if IP_Hdr.Protocol = IP_Proto_ICMP then
         NakedCore.Networking.IPv4.Process_ICMP_Echo
           (Cfg         => Eng.Cfg,
            Frame       => In_Frame,
            Frame_Len   => In_Len,
            Eth_Src_MAC => Eth_Hdr.Src_MAC,
            IP_Hdr      => IP_Hdr,
            Out_Frame   => Out_Frame,
            Out_Len     => Out_Len,
            Has_Reply   => Has_Reply,
            Status      => Net_St);
         if Has_Reply then
            Eng.Stats.ICMP_Replies := Eng.Stats.ICMP_Replies + 1;
         end if;
         return;
      end if;

      --  3. Authoritative DNS over UDP :53
      if IP_Hdr.Protocol = IP_Proto_UDP then
         NakedDNS_Server.Handle_Frame
           (Srv       => Eng.DNS,
            Store     => Store,
            In_Frame  => In_Frame,
            In_Len    => In_Len,
            Now_Sec   => Now_Sec,
            Out_Frame => Out_Frame,
            Out_Len   => Out_Len,
            Has_Reply => Has_Reply);
         if Has_Reply then
            Eng.Stats.DNS_Replies := Eng.Stats.DNS_Replies + 1;
         end if;
         return;
      end if;

      Eng.Stats.Dropped := Eng.Stats.Dropped + 1;
   end Process_RX_Frame;

   procedure Tick
     (Eng     : in out NIC_Engine;
      Store   : in out NakedDNS_Store.Record_Store;
      Now_Sec : Unsigned_64)
   is
      Reaped : Natural := 0;
   begin
      if not Eng.Initialized then
         return;
      end if;

      if Now_Sec > Eng.Last_Reap_Sec then
         Eng.Last_Reap_Sec := Now_Sec;
         NakedDNS_Store.Reap_Expired (Store, Now_Sec, Reaped);
         Eng.Stats.TTL_Reaped := Eng.Stats.TTL_Reaped + Unsigned_64 (Reaped);
      end if;
   end Tick;

end NakedDNS_NIC_Loop;
