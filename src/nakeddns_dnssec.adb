------------------------------------------------------------------------------
--  NakedDNS_DNSSEC — Implementation (SPARKNaCl.Sign Ed25519 / RFC 8080)    --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedDNS_DNSSEC is

   use type SPARKNaCl.I32;

   procedure Write_U16 (V : Unsigned_16; B : in out DNS_Buffer; Pos : Positive)
     with Pre => Pos >= B'First and then Pos < B'Last
   is
   begin
      B (Pos)     := Unsigned_8 (Shift_Right (V, 8));
      B (Pos + 1) := Unsigned_8 (V and 16#FF#);
   end Write_U16;

   procedure Write_U32 (V : Unsigned_32; B : in out DNS_Buffer; Pos : Positive)
     with Pre => B'Last >= 3 and then Pos >= B'First and then Pos <= B'Last - 3
   is
   begin
      B (Pos)     := Unsigned_8 (Shift_Right (V, 24) and 16#FF#);
      B (Pos + 1) := Unsigned_8 (Shift_Right (V, 16) and 16#FF#);
      B (Pos + 2) := Unsigned_8 (Shift_Right (V, 8)  and 16#FF#);
      B (Pos + 3) := Unsigned_8 (V and 16#FF#);
   end Write_U32;

   procedure Build_DNSKEY_RData
     (Flags    : Unsigned_16;
      PK_Bytes : Key_Bytes_32;
      RData    : out DNS_Buffer)
     with Pre => RData'First = 1 and then RData'Length >= 36
   is
   begin
      RData := (others => 0);
      Write_U16 (Flags, RData, 1);
      RData (3) := Protocol_DNSSEC;
      RData (4) := Alg_Ed25519;
      for I in 1 .. 32 loop
         RData (4 + I) := PK_Bytes (I);
      end loop;
   end Build_DNSKEY_RData;

   function Compute_Key_Tag
     (Flags    : Unsigned_16;
      PK_Bytes : Key_Bytes_32) return Unsigned_16
   is
      RData : DNS_Buffer (1 .. 36);
      Ac    : Unsigned_32 := 0;
   begin
      Build_DNSKEY_RData (Flags, PK_Bytes, RData);
      for I in 0 .. 35 loop
         if (I mod 2) = 1 then
            Ac := Ac + Unsigned_32 (RData (I + 1));
         else
            Ac := Ac + Shift_Left (Unsigned_32 (RData (I + 1)), 8);
         end if;
      end loop;
      Ac := Ac + (Shift_Right (Ac, 16) and 16#FFFF#);
      return Unsigned_16 (Ac and 16#FFFF#);
   end Compute_Key_Tag;

   procedure Init_Zone_Key
     (ZK       : out Zone_Key;
      Zone     : DNS_Name;
      Seed_32  : Key_Bytes_32;
      Flags    : Unsigned_16 := DNSKEY_Flags_ZSK)
   is
      Seed_NaCl : SPARKNaCl.Bytes_32 := (others => 0);
      PK_NaCl   : SPARKNaCl.Bytes_32;
      PK_Out    : Key_Bytes_32 := (others => 0);
   begin
      for I in 0 .. 31 loop
         Seed_NaCl (SPARKNaCl.N32 (I)) := SPARKNaCl.Byte (Seed_32 (I + 1));
      end loop;
      ZK.Zone  := Zone;
      ZK.Flags := Flags;
      SPARKNaCl.Sign.Keypair (Seed_NaCl, ZK.PK, ZK.SK);
      PK_NaCl := SPARKNaCl.Sign.Serialize (ZK.PK);
      for I in 0 .. 31 loop
         PK_Out (I + 1) := Unsigned_8 (PK_NaCl (SPARKNaCl.N32 (I)));
      end loop;
      ZK.Key_Tag     := Compute_Key_Tag (Flags, PK_Out);
      ZK.Initialized := True;
   end Init_Zone_Key;

   procedure Export_DNSKEY_RData
     (ZK      : Zone_Key;
      Out_Buf : out DNS_Buffer;
      Out_Len : out Natural)
   is
      PK_NaCl : SPARKNaCl.Bytes_32;
      PK_Out  : Key_Bytes_32 := (others => 0);
   begin
      Out_Buf := (others => 0);
      Out_Len := 0;
      if not ZK.Initialized or else ZK.Zone.Len > Max_QName_Len then
         return;
      end if;
      PK_NaCl := SPARKNaCl.Sign.Serialize (ZK.PK);
      for I in 0 .. 31 loop
         PK_Out (I + 1) := Unsigned_8 (PK_NaCl (SPARKNaCl.N32 (I)));
      end loop;
      Build_DNSKEY_RData (ZK.Flags, PK_Out, Out_Buf);
      Out_Len := 36;
   end Export_DNSKEY_RData;

   --  Build RFC 4034 Sec 3.1.8.1 signed data prefix (18 bytes + signer name
   --  + RRset bytes).
   procedure Build_Signed_Input
     (Meta       : RRSIG_Meta;
      RRset_Data : DNS_Buffer;
      Out_Msg    : out DNS_Buffer;
      Out_Len    : out Natural)
     with Pre => Meta.Signer_Name.Len <= Max_QName_Len
                 and then RRset_Data'First = 1
                 and then RRset_Data'Length <= 256
                 and then Out_Msg'First = 1
                 and then Out_Msg'Length >= 18 + Max_QName_Len + 256
   is
      Pos : Natural := 19;
   begin
      Out_Msg := (others => 0);
      Write_U16 (Meta.Type_Covered, Out_Msg, 1);
      Out_Msg (3) := Meta.Algorithm;
      Out_Msg (4) := Meta.Labels;
      Write_U32 (Meta.Original_TTL, Out_Msg, 5);
      Write_U32 (Meta.Sig_Exp,      Out_Msg, 9);
      Write_U32 (Meta.Sig_Incept,   Out_Msg, 13);
      Write_U16 (Meta.Key_Tag,      Out_Msg, 17);

      for I in 1 .. Meta.Signer_Name.Len loop
         pragma Loop_Invariant (Pos >= 19 and then Pos <= 18 + I);
         exit when Pos > Out_Msg'Last;
         Out_Msg (Pos) := Meta.Signer_Name.Bytes (I);
         Pos := Pos + 1;
      end loop;
      for I in 0 .. RRset_Data'Length - 1 loop
         pragma Loop_Invariant (Pos >= 19 and then Pos <= 19 + Max_QName_Len + I);
         exit when Pos > Out_Msg'Last;
         Out_Msg (Pos) := RRset_Data (RRset_Data'First + I);
         Pos := Pos + 1;
      end loop;
      Out_Len := Pos - 1;
   end Build_Signed_Input;

   procedure Sign_RRset
     (ZK           : Zone_Key;
      Type_Covered : Unsigned_16;
      Labels       : Unsigned_8;
      Original_TTL : Unsigned_32;
      Sig_Incept   : Unsigned_32;
      Sig_Exp      : Unsigned_32;
      RRset_Data   : DNS_Buffer;
      Meta         : out RRSIG_Meta;
      Signature    : out Sig_Bytes;
      Ok           : out Boolean)
   is
      Max_Msg : constant := 18 + Max_QName_Len + 256;
      Msg_Buf : DNS_Buffer (1 .. Max_Msg);
      Msg_Len : Natural := 0;
   begin
      Meta :=
        (Type_Covered => Type_Covered,
         Algorithm    => Alg_Ed25519,
         Labels       => Labels,
         Original_TTL => Original_TTL,
         Sig_Exp      => Sig_Exp,
         Sig_Incept   => Sig_Incept,
         Key_Tag      => ZK.Key_Tag,
         Signer_Name  => ZK.Zone);
      Signature := (others => 0);
      Ok        := False;

      if not ZK.Initialized or else ZK.Zone.Len > Max_QName_Len then
         return;
      end if;

      Build_Signed_Input (Meta, RRset_Data, Msg_Buf, Msg_Len);
      if Msg_Len = 0 or else Msg_Len > Max_Msg then
         return;
      end if;

      declare
         M_Last  : constant SPARKNaCl.I32 := SPARKNaCl.I32 (Msg_Len) - 1;
         SM_Last : constant SPARKNaCl.I32 :=
           SPARKNaCl.I32 (Msg_Len) + SPARKNaCl.Sign.Sign_Bytes - 1;
         M_NaCl  : SPARKNaCl.Byte_Seq (0 .. M_Last) := (others => 0);
         SM_NaCl : SPARKNaCl.Byte_Seq (0 .. SM_Last);
      begin
         for I in 0 .. Msg_Len - 1 loop
            M_NaCl (SPARKNaCl.I32 (I)) := SPARKNaCl.Byte (Msg_Buf (I + 1));
         end loop;
         SPARKNaCl.Sign.Sign (SM_NaCl, M_NaCl, ZK.SK);
         for I in 0 .. Max_Sig_Bytes - 1 loop
            Signature (I + 1) := Unsigned_8 (SM_NaCl (SPARKNaCl.I32 (I)));
         end loop;
         Ok := True;
      end;
   end Sign_RRset;

   procedure Verify_RRset
     (PK_Bytes   : Key_Bytes_32;
      Meta       : RRSIG_Meta;
      RRset_Data : DNS_Buffer;
      Signature  : Sig_Bytes;
      Valid      : out Boolean)
   is
      Max_Msg : constant := 18 + Max_QName_Len + 256;
      Msg_Buf : DNS_Buffer (1 .. Max_Msg);
      Msg_Len : Natural := 0;
      PK_NaCl : SPARKNaCl.Bytes_32 := (others => 0);
      PK      : SPARKNaCl.Sign.Signing_PK;
      MLen    : SPARKNaCl.I32 := 0;
   begin
      Valid := False;
      for I in 0 .. 31 loop
         PK_NaCl (SPARKNaCl.N32 (I)) := SPARKNaCl.Byte (PK_Bytes (I + 1));
      end loop;
      SPARKNaCl.Sign.PK_From_Bytes (PK_NaCl, PK);

      Build_Signed_Input (Meta, RRset_Data, Msg_Buf, Msg_Len);
      if Msg_Len = 0 or else Msg_Len > Max_Msg then
         return;
      end if;

      declare
         SM_Len  : constant SPARKNaCl.I32 :=
           SPARKNaCl.I32 (Msg_Len) + SPARKNaCl.Sign.Sign_Bytes;
         SM_NaCl : SPARKNaCl.Byte_Seq (0 .. SM_Len - 1) := (others => 0);
         M_Out   : SPARKNaCl.Byte_Seq (0 .. SM_Len - 1) := (others => 0);
         Status  : Boolean := False;
      begin
         for I in 0 .. Max_Sig_Bytes - 1 loop
            SM_NaCl (SPARKNaCl.I32 (I)) := SPARKNaCl.Byte (Signature (I + 1));
         end loop;
         for I in 0 .. Msg_Len - 1 loop
            SM_NaCl (SPARKNaCl.I32 (Max_Sig_Bytes + I)) :=
              SPARKNaCl.Byte (Msg_Buf (I + 1));
         end loop;
         SPARKNaCl.Sign.Open (M_Out, Status, MLen, SM_NaCl, PK);
         Valid := Status and then (MLen = SPARKNaCl.I32 (Msg_Len));
      end;
   end Verify_RRset;

end NakedDNS_DNSSEC;
