------------------------------------------------------------------------------
--  test_nakeddns — Host verification suite for NakedDNS                    --
--  Run with -gnata (assertions & SPARK contracts enabled).                 --
------------------------------------------------------------------------------
with Ada.Text_IO;        use Ada.Text_IO;
with Interfaces;         use Interfaces;
with NakedDNS_Wire;      use NakedDNS_Wire;
with NakedDNS_Store;     use NakedDNS_Store;
with NakedDNS_RateLimit; use NakedDNS_RateLimit;
with NakedDNS_Server;
with NakedDNS_NIC_Loop;
with NakedDNS_DNSSEC;
with NakedCore;
with NakedCore.Networking;
with NakedCore.Networking.ARP;
with NakedCore.Networking.Ethernet;
with NakedCore.Networking.IPv4;
with NakedCore.Networking.UDP;

procedure Test_NakedDNS is

   procedure Encode_Query
     (Name   : String;
      QType  : Unsigned_16;
      ID     : Unsigned_16;
      Buf    : out DNS_Buffer;
      Len    : out Natural)
   is
      Pos       : Natural := 13;
      Lbl_Start : Natural := Name'First;
      Lbl_Len   : Natural;
   begin
      Buf := (others => 0);
      Buf (1) := Unsigned_8 (Shift_Right (ID, 8));
      Buf (2) := Unsigned_8 (ID and 16#FF#);
      Buf (3) := 16#01#; -- RD
      Buf (6) := 1;      -- QDCOUNT = 1

      for I in Name'First .. Name'Last + 1 loop
         if I > Name'Last or else Name (I) = '.' then
            Lbl_Len := I - Lbl_Start;
            Buf (Pos) := Unsigned_8 (Lbl_Len);
            Pos := Pos + 1;
            for J in Lbl_Start .. I - 1 loop
               Buf (Pos) := Unsigned_8 (Character'Pos (Name (J)));
               Pos := Pos + 1;
            end loop;
            Lbl_Start := I + 1;
         end if;
      end loop;
      Buf (Pos) := 0;
      Pos := Pos + 1;
      Buf (Pos) := Unsigned_8 (Shift_Right (QType, 8));
      Buf (Pos + 1) := Unsigned_8 (QType and 16#FF#);
      Buf (Pos + 2) := 0;
      Buf (Pos + 3) := 1; -- IN
      Len := Pos + 3;
   end Encode_Query;

   S_Acc      : constant access Record_Store := new Record_Store;
   RL         : Rate_Limiter;
   Q_Buf      : DNS_Buffer (1 .. Max_DNS_Packet);
   R_Buf      : DNS_Buffer (1 .. Max_DNS_Packet);
   Q_Len      : Natural;
   R_Len      : Natural;
   Q          : DNS_Query;
   St         : DNS_Status;
   H1, H2, H3 : Slab.Slab_Handle;
   Ok         : Boolean;
   Hit        : Boolean;
   Freed      : Boolean;
   Reaped     : Natural;
   Allowed    : Boolean;
   Stats      : Store_Stats;

   Txt_Payload : constant DNS_Buffer (1 .. 14) :=
     (Character'Pos ('v'), Character'Pos ('='), Character'Pos ('s'),
      Character'Pos ('p'), Character'Pos ('f'), Character'Pos ('1'),
      Character'Pos (' '), Character'Pos ('-'), Character'Pos ('a'),
      Character'Pos ('l'), Character'Pos ('l'), Character'Pos (' '),
      Character'Pos ('o'), Character'Pos ('k'));

begin
   Init (S_Acc.all, Max_RAM_B => 8 * 1024 * 1024);
   Stats := Get_Stats (S_Acc.all);
   pragma Assert (Stats.Allocated_Chunks = 0);
   Put_Line ("[PASS] Init allocates 0 chunks (0 bytes used)");

   --  1. Insert A, AAAA, TXT records (grows 1st chunk on demand)
   Upsert_A
     (S_Acc.all, Make_Name ("api.naked.local"),
      (192, 168, 50, 2), TTL_Sec => 60, Now_Sec => 100,
      Owner => 1, Handle => H1, Ok => Ok);
   pragma Assert (Ok);

   Upsert_AAAA
     (S_Acc.all, Make_Name ("api.naked.local"),
      (16#20#, 16#01#, 16#0D#, 16#B8#, others => 1),
      TTL_Sec => 60, Now_Sec => 100,
      Owner => 1, Handle => H2, Ok => Ok);
   pragma Assert (Ok);

   Upsert_TXT
     (S_Acc.all, Make_Name ("api.naked.local"),
      Txt_Payload, TTL_Sec => 5, Now_Sec => 100,
      Owner => 1, Handle => H3, Ok => Ok);
   pragma Assert (Ok);

   Stats := Get_Stats (S_Acc.all);
   pragma Assert (Stats.Active_Records = 3 and then Stats.Allocated_Chunks = 1);
   Put_Line ("[PASS] Dynamic chunk grew on demand (3 records, 1 chunk)");

   --  2. Resolve A query (case-insensitive)
   Encode_Query ("API.Naked.Local", Type_A, 16#1234#, Q_Buf, Q_Len);
   Parse_Query (Q_Buf (1 .. Q_Len), Q, St);
   pragma Assert (St = DNS_OK);
   Resolve (S_Acc.all, Q, Now_Sec => 102, Out_Buf => R_Buf, Out_Len => R_Len, Hit => Hit);
   pragma Assert (Hit and then R_Len > 16);
   pragma Assert ((R_Buf (4) and 16#0F#) = RCode_OK);
   pragma Assert (R_Buf (R_Len - 3) = 192 and then R_Buf (R_Len) = 2);
   Put_Line ("[PASS] A record resolved (case-insensitive, 192.168.50.2)");

   --  3. Resolve AAAA query
   Encode_Query ("api.naked.local", Type_AAAA, 16#1235#, Q_Buf, Q_Len);
   Parse_Query (Q_Buf (1 .. Q_Len), Q, St);
   pragma Assert (St = DNS_OK);
   Resolve (S_Acc.all, Q, Now_Sec => 102, Out_Buf => R_Buf, Out_Len => R_Len, Hit => Hit);
   pragma Assert (Hit and then R_Len > 28);
   pragma Assert (R_Buf (R_Len - 15) = 16#20# and then R_Buf (R_Len) = 1);
   Put_Line ("[PASS] AAAA record resolved");

   --  4. Resolve TXT query before TTL expiry (t=102 < 105)
   Encode_Query ("api.naked.local", Type_TXT, 16#1236#, Q_Buf, Q_Len);
   Parse_Query (Q_Buf (1 .. Q_Len), Q, St);
   pragma Assert (St = DNS_OK);
   Resolve (S_Acc.all, Q, Now_Sec => 102, Out_Buf => R_Buf, Out_Len => R_Len, Hit => Hit);
   pragma Assert (Hit and then R_Len > 14);
   Put_Line ("[PASS] TXT record resolved before TTL expiry");

   --  5. TXT TTL expiry -> NXDOMAIN & auto-reap (t=106 >= 105)
   Reap_Expired (S_Acc.all, Now_Sec => 106, Reaped => Reaped);
   pragma Assert (Reaped = 1);
   Resolve (S_Acc.all, Q, Now_Sec => 106, Out_Buf => R_Buf, Out_Len => R_Len, Hit => Hit);
   pragma Assert (not Hit and then (R_Buf (4) and 16#0F#) = RCode_NXDomain);
   Put_Line ("[PASS] Expired TXT reaped and returns NXDOMAIN");

   --  6. Unknown name -> NXDOMAIN
   Encode_Query ("missing.naked.local", Type_A, 16#2222#, Q_Buf, Q_Len);
   Parse_Query (Q_Buf (1 .. Q_Len), Q, St);
   pragma Assert (St = DNS_OK);
   Resolve (S_Acc.all, Q, Now_Sec => 106, Out_Buf => R_Buf, Out_Len => R_Len, Hit => Hit);
   pragma Assert (not Hit and then (R_Buf (4) and 16#0F#) = RCode_NXDomain);
   Put_Line ("[PASS] Unknown record returns NXDOMAIN");

   --  7. Self-referencing compression-pointer loop rejected
   Q_Buf := (others => 0);
   Q_Buf (1) := 16#AB#; Q_Buf (2) := 16#CD#;
   Q_Buf (6) := 1;
   Q_Buf (13) := 16#C0#; Q_Buf (14) := 16#0C#; -- points to itself (offset 12)
   Parse_Query (Q_Buf (1 .. 18), Q, St);
   pragma Assert (St = DNS_Pointer_Loop);
   Build_Error_Response (Q, RCode_FormErr, R_Buf, R_Len);
   pragma Assert (R_Len = Header_Len and then (R_Buf (4) and 16#0F#) = RCode_FormErr);
   Put_Line ("[PASS] Compression-pointer loop CVE blocked (FORMERR)");

   --  8. Truncated packet rejected
   Parse_Query (Q_Buf (1 .. 6), Q, St);
   pragma Assert (St = DNS_Bad_Packet);
   Put_Line ("[PASS] Truncated DNS packet rejected");

   --  9. Remove remaining records -> chunk auto-reclaimed to 0 bytes
   Remove (S_Acc.all, H1, Freed);
   pragma Assert (Freed);
   Remove (S_Acc.all, H2, Freed);
   pragma Assert (Freed);
   Remove (S_Acc.all, H1, Freed); -- double-free must be rejected
   pragma Assert (not Freed);
   Stats := Get_Stats (S_Acc.all);
   pragma Assert (Stats.Active_Records = 0 and then Stats.Allocated_Chunks = 0);
   pragma Assert (Stats.Reclaimed_Chunks = 1 and then Stats.Allocated_Bytes = 0);
   Put_Line ("[PASS] Auto-reclaimed chunk to 0 bytes; double-free rejected");

   --  10. Per-source-IP token bucket rate limiting
   Init (RL, Burst => 3, Refill => 1);
   Allow (RL, 16#0A000001#, Now_Sec => 10, Allowed => Allowed);
   pragma Assert (Allowed);
   Allow (RL, 16#0A000001#, Now_Sec => 10, Allowed => Allowed);
   pragma Assert (Allowed);
   Allow (RL, 16#0A000001#, Now_Sec => 10, Allowed => Allowed);
   pragma Assert (Allowed);
   Allow (RL, 16#0A000001#, Now_Sec => 10, Allowed => Allowed);
   pragma Assert (not Allowed and then RL.Drops = 1);
   Allow (RL, 16#0A000001#, Now_Sec => 11, Allowed => Allowed); -- +1 token refill
   pragma Assert (Allowed);
   Put_Line ("[PASS] Rate limiter burst/drop/refill verified");

   --  11. Full L2-L4 raw Ethernet/IPv4/UDP :53 round-trip via NakedCore.Networking.UDP
   declare
      use type NakedCore.Status_Code;
      package Net renames NakedCore.Networking;
      Srv_Cfg : constant Net.Static_IPv4_Config :=
        (Local_MAC   => (16#52#, 16#54#, 16#00#, 16#12#, 16#34#, 16#56#),
         Local_IP    => (192, 168, 50, 2),
         Subnet_Mask => (255, 255, 255, 0),
         Gateway_IP  => (192, 168, 50, 1));
      Cli_Cfg : constant Net.Static_IPv4_Config :=
        (Local_MAC   => (16#AA#, 16#BB#, 16#CC#, 16#00#, 16#00#, 16#01#),
         Local_IP    => (192, 168, 50, 10),
         Subnet_Mask => (255, 255, 255, 0),
         Gateway_IP  => (192, 168, 50, 1));
      Srv       : NakedDNS_Server.DNS_Server;
      Cli_UDP   : Net.UDP.UDP_Table;
      Net_St    : NakedCore.Status_Code;
      Tx_Frame  : Net.Frame_Buffer;
      Tx_Len    : Net.Frame_Length;
      Rx_Frame  : Net.Frame_Buffer;
      Rx_Len    : Net.Frame_Length;
      Has_Reply : Boolean;
      H_Live    : Slab.Slab_Handle;
      Eth_Hdr   : Net.Ethernet.Ethernet_Header;
      IP_Hdr    : Net.IPv4.IPv4_Header;
      UDP_View  : Net.UDP.UDP_Datagram_View;
      Matched   : Boolean;
   begin
      Upsert_A
        (S_Acc.all, Make_Name ("kv.naked.local"),
         (10, 0, 0, 42), TTL_Sec => 60, Now_Sec => 200,
         Owner => 1, Handle => H_Live, Ok => Ok);
      pragma Assert (Ok);

      NakedDNS_Server.Init (Srv, Srv_Cfg, RL_Burst => 2, RL_Refill => 1, Status => Net_St);
      pragma Assert (Net_St = NakedCore.Status_OK);

      Net.UDP.Initialize (Cli_UDP);
      Net.UDP.Bind_Port (Cli_UDP, 53000, Net_St);
      pragma Assert (Net_St = NakedCore.Status_OK);

      --  Build real Ethernet/IPv4/UDP DNS query frame to port 53
      Encode_Query ("kv.naked.local", Type_A, 16#7777#, Q_Buf, Q_Len);
      declare
         Q_Payload : NakedCore.Byte_Array (1 .. Q_Len);
      begin
         for I in 1 .. Q_Len loop
            Q_Payload (I) := NakedCore.Byte (Q_Buf (I));
         end loop;
         Net.UDP.Build_Datagram_Frame
           (Cli_UDP, Cli_Cfg, Srv_Cfg.Local_MAC, Srv_Cfg.Local_IP,
            Src_Port => 53000, Dst_Port => 53,
            Payload => Q_Payload, Out_Frame => Tx_Frame, Out_Len => Tx_Len,
            Status => Net_St);
         pragma Assert (Net_St = NakedCore.Status_OK);
      end;

      NakedDNS_Server.Handle_Frame
        (Srv, S_Acc.all, Tx_Frame, Tx_Len, Now_Sec => 200,
         Out_Frame => Rx_Frame, Out_Len => Rx_Len, Has_Reply => Has_Reply);
      pragma Assert (Has_Reply and then Rx_Len > 42);

      --  Parse reply back through NakedCore L2-L4 stack and verify IP 10.0.0.42
      Net.Ethernet.Parse_Frame (Rx_Frame, Rx_Len, Eth_Hdr, Net_St);
      pragma Assert (Net_St = NakedCore.Status_OK);
      Net.IPv4.Parse_IPv4_Packet (Rx_Frame, Rx_Len, IP_Hdr, Net_St);
      pragma Assert (Net_St = NakedCore.Status_OK);
      Net.UDP.Parse_Datagram (Cli_UDP, Rx_Frame, Rx_Len, IP_Hdr, UDP_View, Matched, Net_St);
      pragma Assert (Net_St = NakedCore.Status_OK and then Matched);
      pragma Assert (UDP_View.Src_Port = 53 and then UDP_View.Dst_Port = 53000);
      pragma Assert (Unsigned_8 (Rx_Frame (UDP_View.Payload_First + UDP_View.Payload_Len - 4)) = 10
                     and then Unsigned_8 (Rx_Frame (UDP_View.Payload_First + UDP_View.Payload_Len - 1)) = 42);
      Put_Line ("[PASS] Raw Ethernet/IPv4/UDP :53 query -> 10.0.0.42 reply via NakedCore");

      --  2nd query allowed (burst=2), 3rd query dropped by RRL
      NakedDNS_Server.Handle_Frame
        (Srv, S_Acc.all, Tx_Frame, Tx_Len, Now_Sec => 200,
         Out_Frame => Rx_Frame, Out_Len => Rx_Len, Has_Reply => Has_Reply);
      pragma Assert (Has_Reply);
      NakedDNS_Server.Handle_Frame
        (Srv, S_Acc.all, Tx_Frame, Tx_Len, Now_Sec => 200,
         Out_Frame => Rx_Frame, Out_Len => Rx_Len, Has_Reply => Has_Reply);
      pragma Assert (not Has_Reply and then Srv.Stats.Rate_Dropped = 1);
      Put_Line ("[PASS] Raw UDP :53 RRL enforced (burst=2, 3rd dropped)");

      --  Wrong UDP destination port ignored cleanly
      declare
         P : constant NakedCore.Byte_Array (1 .. 4) := (1, 2, 3, 4);
      begin
         Net.UDP.Build_Datagram_Frame
           (Cli_UDP, Cli_Cfg, Srv_Cfg.Local_MAC, Srv_Cfg.Local_IP,
            Src_Port => 53000, Dst_Port => 9999,
            Payload => P, Out_Frame => Tx_Frame, Out_Len => Tx_Len,
            Status => Net_St);
      end;
      NakedDNS_Server.Handle_Frame
        (Srv, S_Acc.all, Tx_Frame, Tx_Len, Now_Sec => 200,
         Out_Frame => Rx_Frame, Out_Len => Rx_Len, Has_Reply => Has_Reply);
      pragma Assert (not Has_Reply and then Srv.Stats.Ignored = 1);
      Put_Line ("[PASS] Non-DNS UDP port ignored cleanly");

      --  12. NakedDNS_NIC_Loop: ARP request + ICMP echo + DNS + TTL reap tick
      declare
         Eng       : NakedDNS_NIC_Loop.NIC_Engine;
         ARP_Req   : Net.Frame_Buffer;
         ARP_Len   : Net.Frame_Length;
         ICMP_Req  : Net.Frame_Buffer := (others => 0);
         ICMP_Len  : Net.Frame_Length;
         H_TTL     : Slab.Slab_Handle;
         Before_S  : Store_Stats;
         After_S   : Store_Stats;
      begin
         NakedDNS_NIC_Loop.Init (Eng, Srv_Cfg, RL_Burst => 4, RL_Refill => 2, Status => Net_St);
         pragma Assert (Net_St = NakedCore.Status_OK);

         --  ARP who-has 192.168.50.2
         Net.ARP.Build_ARP_Frame
           (Out_Frame  => ARP_Req,
            Out_Len    => ARP_Len,
            Eth_Dst    => Net.Broadcast_MAC,
            Operation  => Net.ARP.ARP_Op_Request,
            Sender_MAC => Cli_Cfg.Local_MAC,
            Sender_IP  => Cli_Cfg.Local_IP,
            Target_MAC => Net.Zero_MAC,
            Target_IP  => Srv_Cfg.Local_IP);
         NakedDNS_NIC_Loop.Process_RX_Frame
           (Eng, S_Acc.all, ARP_Req, ARP_Len, Now_Sec => 300,
            Out_Frame => Rx_Frame, Out_Len => Rx_Len, Has_Reply => Has_Reply);
         pragma Assert (Has_Reply and then Rx_Len = Net.ARP_Frame_Bytes);
         pragma Assert (Eng.Stats.ARP_Replies = 1);
         Put_Line ("[PASS] NIC loop answered ARP who-has 192.168.50.2");

         --  ICMP echo request (ping)
         Net.Ethernet.Write_Header
           (ICMP_Req, Srv_Cfg.Local_MAC, Cli_Cfg.Local_MAC, Net.EtherType_IPv4);
         Net.IPv4.Write_IPv4_Header
           (ICMP_Req, Payload_Len => 8, Ident => 1,
            Protocol => Net.IP_Proto_ICMP,
            Src_IP => Cli_Cfg.Local_IP, Dst_IP => Srv_Cfg.Local_IP,
            Total_Frame => ICMP_Len);
         ICMP_Req (35) := 8; -- Echo Request
         ICMP_Req (36) := 0;
         Net.Write_BE16 (ICMP_Req, 39, 16#0102#); -- ID
         Net.Write_BE16 (ICMP_Req, 41, 1);        -- Seq
         Net.Write_BE16 (ICMP_Req, 37, Net.Internet_Checksum (ICMP_Req, 35, 8));
         NakedDNS_NIC_Loop.Process_RX_Frame
           (Eng, S_Acc.all, ICMP_Req, ICMP_Len, Now_Sec => 300,
            Out_Frame => Rx_Frame, Out_Len => Rx_Len, Has_Reply => Has_Reply);
         pragma Assert (Has_Reply and then Rx_Frame (35) = 0); -- Echo Reply
         pragma Assert (Eng.Stats.ICMP_Replies = 1);
         Put_Line ("[PASS] NIC loop answered ICMP Echo (ping)");

         --  DNS query via NIC loop
         NakedDNS_NIC_Loop.Process_RX_Frame
           (Eng, S_Acc.all, Tx_Frame, Tx_Len, Now_Sec => 300,
            Out_Frame => Rx_Frame, Out_Len => Rx_Len, Has_Reply => Has_Reply);
         pragma Assert (not Has_Reply); -- port 9999 ignored by DNS
         Encode_Query ("kv.naked.local", Type_A, 16#8888#, Q_Buf, Q_Len);
         declare
            QP : NakedCore.Byte_Array (1 .. Q_Len);
         begin
            for I in 1 .. Q_Len loop
               QP (I) := NakedCore.Byte (Q_Buf (I));
            end loop;
            Net.UDP.Build_Datagram_Frame
              (Cli_UDP, Cli_Cfg, Srv_Cfg.Local_MAC, Srv_Cfg.Local_IP,
               Src_Port => 53000, Dst_Port => 53,
               Payload => QP, Out_Frame => Tx_Frame, Out_Len => Tx_Len,
               Status => Net_St);
         end;
         Upsert_A
           (S_Acc.all, Make_Name ("temp.naked.local"),
            (10, 0, 0, 99), TTL_Sec => 2, Now_Sec => 300,
            Owner => 1, Handle => H_TTL, Ok => Ok);
         pragma Assert (Ok);
         NakedDNS_NIC_Loop.Process_RX_Frame
           (Eng, S_Acc.all, Tx_Frame, Tx_Len, Now_Sec => 300,
            Out_Frame => Rx_Frame, Out_Len => Rx_Len, Has_Reply => Has_Reply);
         pragma Assert (Has_Reply and then Eng.Stats.DNS_Replies = 1);

         --  Tick at t=303 reaps expired temp.naked.local
         Before_S := Get_Stats (S_Acc.all);
         NakedDNS_NIC_Loop.Tick (Eng, S_Acc.all, Now_Sec => 303);
         After_S := Get_Stats (S_Acc.all);
         pragma Assert (Eng.Stats.TTL_Reaped >= 1);
         pragma Assert (After_S.Active_Records < Before_S.Active_Records);
         Put_Line ("[PASS] NIC loop DNS dispatch + periodic TTL reap tick verified");
      end;
   end;

   --  13. RFC 8080 Ed25519 (Algorithm 15) DNSSEC signing & verification
   declare
      Seed : constant NakedDNS_DNSSEC.Key_Bytes_32 :=
        (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
         17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32);
      ZK         : NakedDNS_DNSSEC.Zone_Key;
      DNSKEY_Buf : DNS_Buffer (1 .. NakedDNS_DNSSEC.Max_DNSKEY_Wire);
      DNSKEY_Len : Natural := 0;
      PK_Bytes   : NakedDNS_DNSSEC.Key_Bytes_32;
      Meta       : NakedDNS_DNSSEC.RRSIG_Meta;
      Sig        : NakedDNS_DNSSEC.Sig_Bytes;
      Bad_Sig    : NakedDNS_DNSSEC.Sig_Bytes;
      Valid      : Boolean := False;
      RRset      : constant DNS_Buffer (1 .. 4) := (10, 0, 0, 42);
   begin
      NakedDNS_DNSSEC.Init_Zone_Key
        (ZK, Make_Name ("naked.local"), Seed);
      NakedDNS_DNSSEC.Export_DNSKEY_RData (ZK, DNSKEY_Buf, DNSKEY_Len);
      pragma Assert (DNSKEY_Len = 36);
      pragma Assert (DNSKEY_Buf (3) = NakedDNS_DNSSEC.Protocol_DNSSEC);
      pragma Assert (DNSKEY_Buf (4) = NakedDNS_DNSSEC.Alg_Ed25519);
      for I in 1 .. 32 loop
         PK_Bytes (I) := DNSKEY_Buf (4 + I);
      end loop;

      NakedDNS_DNSSEC.Sign_RRset
        (ZK           => ZK,
         Type_Covered => Type_A,
         Labels       => 2,
         Original_TTL => 60,
         Sig_Incept   => 1_700_000_000,
         Sig_Exp      => 1_700_086_400,
         RRset_Data   => RRset,
         Meta         => Meta,
         Signature    => Sig,
         Ok           => Ok);
      pragma Assert (Ok and then Meta.Algorithm = 15);

      NakedDNS_DNSSEC.Verify_RRset (PK_Bytes, Meta, RRset, Sig, Valid);
      pragma Assert (Valid);

      --  Tampered signature MUST fail verification
      Bad_Sig := Sig;
      Bad_Sig (1) := Bad_Sig (1) xor 16#FF#;
      NakedDNS_DNSSEC.Verify_RRset (PK_Bytes, Meta, RRset, Bad_Sig, Valid);
      pragma Assert (not Valid);
      Put_Line ("[PASS] DNSSEC Ed25519 (RFC 8080 Alg 15) RRSIG sign/verify & tamper reject");
   end;

   Put_Line ("ALL NAKEDDNS TESTS PASSED");
end Test_NakedDNS;
