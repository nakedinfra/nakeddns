------------------------------------------------------------------------------
--  NakedDNS_DNSSEC — RFC 8080 Ed25519 (Algorithm 15) DNSSEC Signing        --
--  License: Apache-2.0 | SPARK_Mode => On | Pure | Zero Heap               --
--                                                                          --
--  Uses formally verified SPARKNaCl.Sign (Ed25519) for:                    --
--    * Zone keypair generation & RFC 4034 DNSKEY (type 48) encoding        --
--    * RFC 4034 Appendix B Key Tag calculation                             --
--    * RFC 4034 RRSIG (type 46) signing & cryptographic verification       --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces; use Interfaces;
with SPARKNaCl;
with SPARKNaCl.Sign;
with NakedDNS_Wire; use NakedDNS_Wire;

package NakedDNS_DNSSEC is

   Type_RRSIG  : constant Unsigned_16 := 46;
   Type_DNSKEY : constant Unsigned_16 := 48;

   Alg_Ed25519 : constant Unsigned_8  := 15; -- RFC 8080
   Protocol_DNSSEC : constant Unsigned_8 := 3;
   DNSKEY_Flags_ZSK : constant Unsigned_16 := 256;

   Max_Sig_Bytes   : constant := 64;
   Max_Key_Bytes   : constant := 32;
   Max_RRSIG_Wire  : constant := 18 + Max_QName_Len + Max_Sig_Bytes;
   Max_DNSKEY_Wire : constant := 4 + Max_Key_Bytes;

   subtype Sig_Bytes    is DNS_Buffer (1 .. Max_Sig_Bytes);
   subtype Key_Bytes_32 is DNS_Buffer (1 .. Max_Key_Bytes);

   type Zone_Key is limited record
      Initialized : Boolean := False;
      Zone        : DNS_Name := Empty_Name;
      Flags       : Unsigned_16 := DNSKEY_Flags_ZSK;
      Key_Tag     : Unsigned_16 := 0;
      PK          : SPARKNaCl.Sign.Signing_PK;
      SK          : SPARKNaCl.Sign.Signing_SK;
   end record;

   type RRSIG_Meta is record
      Type_Covered : Unsigned_16 := Type_A;
      Algorithm    : Unsigned_8  := Alg_Ed25519;
      Labels       : Unsigned_8  := 0;
      Original_TTL : Unsigned_32 := 60;
      Sig_Exp      : Unsigned_32 := 0;
      Sig_Incept   : Unsigned_32 := 0;
      Key_Tag      : Unsigned_16 := 0;
      Signer_Name  : DNS_Name    := Empty_Name;
   end record;

   --  RFC 4034 Appendix B key tag over DNSKEY RDATA (4 + 32 = 36 bytes).
   function Compute_Key_Tag
     (Flags    : Unsigned_16;
      PK_Bytes : Key_Bytes_32) return Unsigned_16;

   --  Initialize an Ed25519 zone signing key from a 32-byte secret seed.
   procedure Init_Zone_Key
     (ZK       : out Zone_Key;
      Zone     : DNS_Name;
      Seed_32  : Key_Bytes_32;
      Flags    : Unsigned_16 := DNSKEY_Flags_ZSK);

   --  Export RFC 4034 DNSKEY RDATA (36 bytes: flags + proto + alg + pubkey).
   procedure Export_DNSKEY_RData
     (ZK      : Zone_Key;
      Out_Buf : out DNS_Buffer;
      Out_Len : out Natural)
     with Pre => Out_Buf'First = 1 and then Out_Buf'Length >= Max_DNSKEY_Wire;

   --  Sign canonical RRset bytes using Ed25519 (RFC 8080) and emit the
   --  64-byte signature plus RFC 4034 RRSIG metadata.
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
     with Pre => RRset_Data'First = 1
                 and then RRset_Data'Length <= 256;

   --  Verify an Ed25519 RRSIG signature over the same canonical RRset bytes
   --  using only the public key bytes (32 bytes, as published in DNSKEY).
   procedure Verify_RRset
     (PK_Bytes   : Key_Bytes_32;
      Meta       : RRSIG_Meta;
      RRset_Data : DNS_Buffer;
      Signature  : Sig_Bytes;
      Valid      : out Boolean)
     with Pre => Meta.Signer_Name.Len <= Max_QName_Len
                 and then RRset_Data'First = 1
                 and then RRset_Data'Length <= 256;

end NakedDNS_DNSSEC;
