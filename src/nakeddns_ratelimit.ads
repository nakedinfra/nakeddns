------------------------------------------------------------------------------
--  NakedDNS_RateLimit — Bounded Per-Source-IP Token Bucket (RRL)           --
--  License: Apache-2.0 | SPARK_Mode => On | Pure | Zero Heap               --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces; use Interfaces;

package NakedDNS_RateLimit is
   pragma Pure;

   Max_Buckets : constant := 256;
   subtype Bucket_Index is Natural range 0 .. Max_Buckets - 1;

   type Bucket is record
      Used       : Boolean     := False;
      Src_IPv4   : Unsigned_32 := 0;
      Tokens     : Natural     := 0;
      Last_Sec   : Unsigned_64 := 0;
   end record;

   type Bucket_Array is array (Bucket_Index) of Bucket;

   type Rate_Limiter is record
      Burst   : Positive     := 20;
      Refill  : Positive     := 10; -- tokens per second
      Drops   : Unsigned_64  := 0;
      Buckets : Bucket_Array := (others => (others => <>));
   end record;

   procedure Init
     (RL     : out Rate_Limiter;
      Burst  : Positive;
      Refill : Positive);

   procedure Allow
     (RL       : in out Rate_Limiter;
      Src_IPv4 : Unsigned_32;
      Now_Sec  : Unsigned_64;
      Allowed  : out Boolean);

end NakedDNS_RateLimit;
