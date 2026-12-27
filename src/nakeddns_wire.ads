------------------------------------------------------------------------------
--  NakedDNS_Wire — SPARK-Safe RFC 1035 DNS Packet Codec & Security Guards  --
--  License: Apache-2.0 | SPARK_Mode => On | Pure | Zero Heap               --
--                                                                          --
--  Features:                                                               --
--    * Bounded UDP DNS parsing (<= 512 B classic / EDNS0 headroom).        --
--    * Hard compression-pointer jump cap (eliminates pointer-loop CVEs).   --
--    * Case-insensitive ASCII domain label matching.                       --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces; use Interfaces;

package NakedDNS_Wire is
   pragma Pure;

   Max_DNS_Packet : constant := 512;
   Max_QName_Len  : constant := 128;
   Max_Jump_Depth : constant := 8;
   Header_Len     : constant := 12;

   Type_A     : constant Unsigned_16 := 1;
   Type_CNAME : constant Unsigned_16 := 5;
   Type_TXT   : constant Unsigned_16 := 16;
   Type_AAAA  : constant Unsigned_16 := 28;
   Class_IN   : constant Unsigned_16 := 1;

   RCode_OK       : constant Unsigned_8 := 0;
   RCode_FormErr  : constant Unsigned_8 := 1;
   RCode_NXDomain : constant Unsigned_8 := 3;
   RCode_Refused  : constant Unsigned_8 := 5;

   subtype DNS_Byte is Unsigned_8;
   type DNS_Buffer is array (Natural range <>) of DNS_Byte;
   subtype QName_Bytes is DNS_Buffer (1 .. Max_QName_Len);
   subtype IPv4_Bytes  is DNS_Buffer (1 .. 4);
   subtype IPv6_Bytes  is DNS_Buffer (1 .. 16);

   type DNS_Name is record
      Len   : Natural     := 0;
      Bytes : QName_Bytes := (others => 0); -- lowercase ASCII dot-form
   end record;

   Empty_Name : constant DNS_Name := (Len => 0, Bytes => (others => 0));

   type DNS_Status is
     (DNS_OK,
      DNS_Bad_Packet,
      DNS_Pointer_Loop);

   type DNS_Query is record
      ID       : Unsigned_16 := 0;
      Flags    : Unsigned_16 := 0;
      QName    : DNS_Name    := Empty_Name;
      QType    : Unsigned_16 := 0;
      QClass   : Unsigned_16 := 0;
      End_Pos  : Natural     := 0;
   end record;

   function Make_Name (S : String) return DNS_Name
     with Pre => S'Length <= Max_QName_Len;

   function Names_Equal (A, B : DNS_Name) return Boolean;

   --  Parse RFC 1035 query packet with strict compression-pointer loop guard.
   procedure Parse_Query
     (Pkt    : DNS_Buffer;
      Query  : out DNS_Query;
      Status : out DNS_Status)
     with Pre => Pkt'First = 1;

   --  Encode DNS header-only error reply (FORMERR / NXDOMAIN / REFUSED).
   procedure Build_Error_Response
     (Query   : DNS_Query;
      RCode   : Unsigned_8;
      Out_Buf : out DNS_Buffer;
      Out_Len : out Natural)
     with Pre => Out_Buf'First = 1
                 and then Out_Buf'Length >= Max_DNS_Packet
                 and then Out_Buf'Last <= Natural'Last - 64;

   --  Encode authoritative A (IPv4) answer using compression pointer 0xC00C.
   procedure Build_A_Response
     (Query   : DNS_Query;
      Addr    : IPv4_Bytes;
      TTL_Sec : Unsigned_32;
      Out_Buf : out DNS_Buffer;
      Out_Len : out Natural)
     with Pre => Out_Buf'First = 1
                 and then Out_Buf'Length >= Max_DNS_Packet
                 and then Out_Buf'Last <= Natural'Last - 64;

   --  Encode authoritative AAAA (IPv6) answer.
   procedure Build_AAAA_Response
     (Query   : DNS_Query;
      Addr    : IPv6_Bytes;
      TTL_Sec : Unsigned_32;
      Out_Buf : out DNS_Buffer;
      Out_Len : out Natural)
     with Pre => Out_Buf'First = 1
                 and then Out_Buf'Length >= Max_DNS_Packet
                 and then Out_Buf'Last <= Natural'Last - 64;

   --  Encode authoritative TXT answer.
   procedure Build_TXT_Response
     (Query   : DNS_Query;
      Txt     : DNS_Buffer;
      TTL_Sec : Unsigned_32;
      Out_Buf : out DNS_Buffer;
      Out_Len : out Natural)
     with Pre => Out_Buf'First = 1
                 and then Out_Buf'Length >= Max_DNS_Packet
                 and then Out_Buf'Last <= Natural'Last - 64
                 and then Txt'Length <= 200;

end NakedDNS_Wire;
