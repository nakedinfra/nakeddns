------------------------------------------------------------------------------
--  NakedDNS_Server — Implementation                                        --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with NakedCore.Networking.Ethernet;
with NakedCore.Networking.IPv4;
with NakedDNS_Wire;

package body NakedDNS_Server is

   use type NakedCore.Status_Code;
   use type NakedCore.Byte_Array;
   use type NakedDNS_Wire.DNS_Status;

   function IPv4_To_U32 (IP : IPv4_Address) return Unsigned_32 is
     (Shift_Left (Unsigned_32 (IP (1)), 24)
      or Shift_Left (Unsigned_32 (IP (2)), 16)
      or Shift_Left (Unsigned_32 (IP (3)), 8)
      or Unsigned_32 (IP (4)));

   procedure Init
     (Srv        : out DNS_Server;
      Cfg        : Static_IPv4_Config;
      RL_Burst   : Positive := 64;
      RL_Refill  : Positive := 32;
      Status     : out NakedCore.Status_Code)
   is
   begin
      Srv.Cfg       := Cfg;
      Srv.UDP_State := (others => <>);
      Srv.Stats     := (others => <>);
      Srv.Bound := False;
      NakedCore.Networking.UDP.Initialize (Srv.UDP_State);
      NakedDNS_RateLimit.Init (Srv.RL, Burst => RL_Burst, Refill => RL_Refill);
      Bind_Port (Srv.UDP_State, DNS_Port, Status);
      Srv.Bound := (Status = NakedCore.Status_OK);
   end Init;

   procedure Handle_Frame
     (Srv       : in out DNS_Server;
      Store     : in out NakedDNS_Store.Record_Store;
      In_Frame  : Frame_Buffer;
      In_Len    : Frame_Length;
      Now_Sec   : Unsigned_64;
      Out_Frame : out Frame_Buffer;
      Out_Len   : out Frame_Length;
      Has_Reply : out Boolean)
   is
      Eth_Hdr   : NakedCore.Networking.Ethernet.Ethernet_Header;
      IP_Hdr    : NakedCore.Networking.IPv4.IPv4_Header;
      UDP_View  : UDP_Datagram_View;
      Matched   : Boolean;
      Net_St    : NakedCore.Status_Code;
      Allowed   : Boolean;
      DNS_Q     : NakedDNS_Wire.DNS_Query;
      DNS_St    : NakedDNS_Wire.DNS_Status;
      Q_Buf     : NakedDNS_Wire.DNS_Buffer (1 .. NakedDNS_Wire.Max_DNS_Packet);
      R_Buf     : NakedDNS_Wire.DNS_Buffer (1 .. NakedDNS_Wire.Max_DNS_Packet);
      R_Len     : Natural := 0;
      Hit       : Boolean := False;
      Tx_Status : NakedCore.Status_Code;
   begin
      Out_Frame := (others => 0);
      Out_Len   := 0;
      Has_Reply := False;

      if not Srv.Bound then
         Srv.Stats.Ignored := Srv.Stats.Ignored + 1;
         return;
      end if;

      --  Layer 2: Ethernet II
      NakedCore.Networking.Ethernet.Parse_Frame (In_Frame, In_Len, Eth_Hdr, Net_St);
      if Net_St /= NakedCore.Status_OK
        or else Eth_Hdr.EtherType /= EtherType_IPv4
      then
         Srv.Stats.Ignored := Srv.Stats.Ignored + 1;
         return;
      end if;

      --  Layer 3: IPv4
      NakedCore.Networking.IPv4.Parse_IPv4_Packet (In_Frame, In_Len, IP_Hdr, Net_St);
      if Net_St /= NakedCore.Status_OK
        or else IP_Hdr.Protocol /= IP_Proto_UDP
        or else IP_Hdr.Dst_IP /= Srv.Cfg.Local_IP
      then
         Srv.Stats.Ignored := Srv.Stats.Ignored + 1;
         return;
      end if;

      --  Layer 4: UDP via NakedCore
      Parse_Datagram (Srv.UDP_State, In_Frame, In_Len, IP_Hdr, UDP_View, Matched, Net_St);
      if Net_St /= NakedCore.Status_OK
        or else not Matched
        or else UDP_View.Dst_Port /= DNS_Port
      then
         Srv.Stats.Ignored := Srv.Stats.Ignored + 1;
         return;
      end if;

      Srv.Stats.Queries_Rx := Srv.Stats.Queries_Rx + 1;

      --  Per-source-IP response rate limiting (RRL)
      NakedDNS_RateLimit.Allow
        (Srv.RL, IPv4_To_U32 (UDP_View.Src_IP), Now_Sec, Allowed);
      if not Allowed then
         Srv.Stats.Rate_Dropped := Srv.Stats.Rate_Dropped + 1;
         return;
      end if;

      --  Copy bounded DNS payload into Wire buffer
      if UDP_View.Payload_Len = 0
        or else UDP_View.Payload_Len > NakedDNS_Wire.Max_DNS_Packet
      then
         Srv.Stats.FormErrs := Srv.Stats.FormErrs + 1;
         return;
      end if;

      Q_Buf := (others => 0);
      for I in 1 .. UDP_View.Payload_Len loop
         Q_Buf (I) := Unsigned_8 (In_Frame (UDP_View.Payload_First - 1 + I));
      end loop;

      --  Layer 7: RFC 1035 DNS query parsing & authoritative lookup
      NakedDNS_Wire.Parse_Query (Q_Buf (1 .. UDP_View.Payload_Len), DNS_Q, DNS_St);
      if DNS_St /= NakedDNS_Wire.DNS_OK then
         NakedDNS_Wire.Build_Error_Response
           (DNS_Q, NakedDNS_Wire.RCode_FormErr, R_Buf, R_Len);
         Srv.Stats.FormErrs := Srv.Stats.FormErrs + 1;
      else
         NakedDNS_Store.Resolve (Store, DNS_Q, Now_Sec, R_Buf, R_Len, Hit);
         if Hit then
            Srv.Stats.Hits := Srv.Stats.Hits + 1;
         else
            Srv.Stats.NXDomains := Srv.Stats.NXDomains + 1;
         end if;
      end if;

      if R_Len = 0
        or else R_Len > Max_UDP_Payload_Bytes
        or else R_Len > NakedDNS_Wire.Max_DNS_Packet
      then
         return;
      end if;

      --  Convert DNS reply into NakedCore Byte_Array and build Ethernet/IPv4/UDP frame
      declare
         P_Len         : constant Positive := R_Len;
         Payload_Bytes : NakedCore.Byte_Array (1 .. P_Len);
      begin
         for I in 1 .. P_Len loop
            Payload_Bytes (I) := NakedCore.Byte (R_Buf (I));
         end loop;

         Build_Datagram_Frame
           (Tbl       => Srv.UDP_State,
            Cfg       => Srv.Cfg,
            Dst_MAC   => Eth_Hdr.Src_MAC,
            Dst_IP    => UDP_View.Src_IP,
            Src_Port  => DNS_Port,
            Dst_Port  => UDP_View.Src_Port,
            Payload   => Payload_Bytes,
            Out_Frame => Out_Frame,
            Out_Len   => Out_Len,
            Status    => Tx_Status);
      end;

      if Tx_Status = NakedCore.Status_OK and then Out_Len > 0 then
         Has_Reply := True;
         Srv.Stats.Replies_Tx := Srv.Stats.Replies_Tx + 1;
      else
         Out_Len := 0;
         Has_Reply := False;
      end if;
   end Handle_Frame;

end NakedDNS_Server;
