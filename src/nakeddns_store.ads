------------------------------------------------------------------------------
--  NakedDNS_Store — Dynamic Chunk-Slab Authoritative DNS Record Store      --
--  License: Apache-2.0 | SPARK_Mode => On | Zero Heap | Auto-Reclaim       --
--                                                                          --
--  Built directly on NakedCore.Memory.Chunk_Slab:                          --
--    * 0 chunks allocated at boot -> grows on demand as records are added. --
--    * Auto-reclaims empty chunks when records are deleted or TTL-expired. --
--    * Generation-tagged handles prevent use-after-free & double-free.     --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces; use Interfaces;
with NakedCore.Memory.Chunk_Slab;
with NakedDNS_Wire; use NakedDNS_Wire;

package NakedDNS_Store is

   package Slab renames NakedCore.Memory.Chunk_Slab;

   Max_TXT_Len : constant := 200;
   subtype TXT_Bytes is DNS_Buffer (1 .. Max_TXT_Len);

   type Record_Kind is (Rec_None, Rec_A, Rec_AAAA, Rec_TXT);

   type DNS_Record is record
      Kind        : Record_Kind := Rec_None;
      Name        : DNS_Name    := Empty_Name;
      TTL_Sec     : Unsigned_32 := 60;
      Expires_At  : Unsigned_64 := 0; -- 0 = never expires (static)
      IPv4        : IPv4_Bytes  := (others => 0);
      IPv6        : IPv6_Bytes  := (others => 0);
      Txt_Len     : Natural     := 0;
      Txt         : TXT_Bytes   := (others => 0);
   end record;

   --  Payload grid mirroring NakedCore.Memory.Chunk_Slab geometry.
   type Chunk_Payloads is array (Slab.Local_Index) of DNS_Record;
   type Payload_Grid   is array (Slab.Chunk_Index) of Chunk_Payloads;

   type Record_Store is record
      Alloc   : Slab.Chunk_Slab_Allocator := (others => <>);
      Records : Payload_Grid              := (others => (others => (others => <>)));
   end record;

   type Store_Stats is record
      Active_Records   : Natural     := 0;
      Allocated_Chunks : Natural     := 0;
      Peak_Chunks      : Natural     := 0;
      Reclaimed_Chunks : Unsigned_64 := 0;
      Allocated_Bytes  : Unsigned_64 := 0;
   end record;

   procedure Init
     (S         : out Record_Store;
      Max_RAM_B : Unsigned_64);

   procedure Upsert_A
     (S       : in out Record_Store;
      Name    : DNS_Name;
      Addr    : IPv4_Bytes;
      TTL_Sec : Unsigned_32;
      Now_Sec : Unsigned_64;
      Owner   : Slab.Owner_ID;
      Handle  : out Slab.Slab_Handle;
      Ok      : out Boolean);

   procedure Upsert_AAAA
     (S       : in out Record_Store;
      Name    : DNS_Name;
      Addr    : IPv6_Bytes;
      TTL_Sec : Unsigned_32;
      Now_Sec : Unsigned_64;
      Owner   : Slab.Owner_ID;
      Handle  : out Slab.Slab_Handle;
      Ok      : out Boolean);

   procedure Upsert_TXT
     (S       : in out Record_Store;
      Name    : DNS_Name;
      Txt     : DNS_Buffer;
      TTL_Sec : Unsigned_32;
      Now_Sec : Unsigned_64;
      Owner   : Slab.Owner_ID;
      Handle  : out Slab.Slab_Handle;
      Ok      : out Boolean)
     with Pre => Txt'Length <= Max_TXT_Len;

   procedure Remove
     (S      : in out Record_Store;
      Handle : Slab.Slab_Handle;
      Freed  : out Boolean);

   --  Resolve query against live (non-expired) records and encode reply.
   procedure Resolve
     (S       : in out Record_Store;
      Query   : DNS_Query;
      Now_Sec : Unsigned_64;
      Out_Buf : out DNS_Buffer;
      Out_Len : out Natural;
      Hit     : out Boolean)
     with Pre => Out_Buf'First = 1
                 and then Out_Buf'Length >= Max_DNS_Packet
                 and then Out_Buf'Last <= Natural'Last - 64;

   --  Sweep expired records and reclaim any empty chunks immediately.
   procedure Reap_Expired
     (S       : in out Record_Store;
      Now_Sec : Unsigned_64;
      Reaped  : out Natural);

   function Get_Stats (S : Record_Store) return Store_Stats;

end NakedDNS_Store;
