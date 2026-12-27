------------------------------------------------------------------------------
--  NakedDNS_RateLimit — Implementation                                     --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedDNS_RateLimit is

   procedure Init
     (RL     : out Rate_Limiter;
      Burst  : Positive;
      Refill : Positive)
   is
   begin
      RL :=
        (Burst   => Burst,
         Refill  => Refill,
         Drops   => 0,
         Buckets => (others => (others => <>)));
   end Init;

   procedure Allow
     (RL       : in out Rate_Limiter;
      Src_IPv4 : Unsigned_32;
      Now_Sec  : Unsigned_64;
      Allowed  : out Boolean)
   is
      Idx    : Bucket_Index := Bucket_Index (Src_IPv4 mod Unsigned_32 (Max_Buckets));
      Elapsed : Unsigned_64;
      Add_Tok : Unsigned_64;
   begin
      --  Direct-mapped slot with deterministic overwrite on hash collision.
      if not RL.Buckets (Idx).Used
        or else RL.Buckets (Idx).Src_IPv4 /= Src_IPv4
      then
         RL.Buckets (Idx) :=
           (Used     => True,
            Src_IPv4 => Src_IPv4,
            Tokens   => RL.Burst,
            Last_Sec => Now_Sec);
      else
         if Now_Sec > RL.Buckets (Idx).Last_Sec then
            Elapsed := Now_Sec - RL.Buckets (Idx).Last_Sec;
            if Elapsed > Unsigned_64 (RL.Burst) then
               Add_Tok := Unsigned_64 (RL.Burst);
            else
               Add_Tok := Elapsed * Unsigned_64 (RL.Refill);
               if Add_Tok > Unsigned_64 (RL.Burst) then
                  Add_Tok := Unsigned_64 (RL.Burst);
               end if;
            end if;

            if Unsigned_64 (RL.Buckets (Idx).Tokens) + Add_Tok >=
               Unsigned_64 (RL.Burst)
            then
               RL.Buckets (Idx).Tokens := RL.Burst;
            else
               RL.Buckets (Idx).Tokens :=
                 RL.Buckets (Idx).Tokens + Natural (Add_Tok);
            end if;
            RL.Buckets (Idx).Last_Sec := Now_Sec;
         end if;
      end if;

      if RL.Buckets (Idx).Tokens > 0 then
         RL.Buckets (Idx).Tokens := RL.Buckets (Idx).Tokens - 1;
         Allowed := True;
      else
         if RL.Drops < Unsigned_64'Last then
            RL.Drops := RL.Drops + 1;
         end if;
         Allowed := False;
      end if;
   end Allow;

end NakedDNS_RateLimit;
