(* Loaded before the library, as another package's top-level helper would be.
   The library must not replace this binding (see "library helpers" test). *)
fun bytesToHex (_ : string) = "client"
