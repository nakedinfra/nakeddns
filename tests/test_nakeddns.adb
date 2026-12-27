------------------------------------------------------------------------------
--  test_nakeddns — Host verification suite for NakedDNS                    --
--  Run with -gnata (assertions & SPARK contracts enabled).                 --
------------------------------------------------------------------------------
with Ada.Text_IO;        use Ada.Text_IO;
with Interfaces;         use Interfaces;
with NakedDNS_Wire;      use NakedDNS_Wire;
with NakedDNS_Store;     use NakedDNS_Store;
with NakedDNS_RateLimit; use NakedDNS_RateLimit;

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

   Put_Line ("ALL NAKEDDNS TESTS PASSED");
end Test_NakedDNS;
