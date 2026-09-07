package ai.passman.crypto

import java.security.KeyFactory
import java.security.KeyPair
import java.security.interfaces.RSAPrivateCrtKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAPublicKeySpec
import java.util.Base64

// Two fixed 2048-bit RSA keypairs, so a wrong-key test fails on the same bytes every run and a suite
// costs one decode rather than a 2048-bit keygen per test method. Fixtures: never real key material.
internal object TestRsaKeys {

    val primary: KeyPair by lazy { decode(PRIMARY_PKCS8) }

    val other: KeyPair by lazy { decode(OTHER_PKCS8) }

    private fun decode(pkcs8: String): KeyPair {
        val factory = KeyFactory.getInstance("RSA")
        val private = factory.generatePrivate(PKCS8EncodedKeySpec(Base64.getDecoder().decode(pkcs8)))
        val crt = private as RSAPrivateCrtKey
        val public = factory.generatePublic(RSAPublicKeySpec(crt.modulus, crt.publicExponent))
        return KeyPair(public, private)
    }

    private const val PRIMARY_PKCS8 =
        "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDiC9OzfYREhdmXDDzD6/rb3hXtkRfF4pIVjxneJvo0" +
        "Gtf5P4PFg7cqdbRZHFXcJObd9aclOKBEWPHxDocLsZHJ7/8YJDOx0egUBpnBeMatnyurZK4KRbIjE8KT+cDw9jicpzSs" +
        "iSnqagR4lWBiud6UzEWC4GkYS0Y3+GumKR72hYt26fa2fS9sgCzySuDnQFH8pJlu074kt2gF+guAGtWyTZiDtuHDVQIG" +
        "UVvHSBgsX+Ay59Ws3eWL9awOqBKohWksKYPjrmmaNtvgMMO7hjN3J5RneJE6xrro+AE8lsOPE9UzDkkO7fcQt45nEQoN" +
        "XYFOOUIDhhmz/myPPAEpES67AgMBAAECggEACwfEtteDIszdR0+jj3Puc9gsfcE8xb0+n6qx+nMwdmZw74q35WV+BKZl" +
        "vItzbSCn22DnXRucRnmIpNiuolVx5ca+TfFGTIEPsBp6WkSIfWRs/xoUnA+2l5uZPRtM3PVG4e4O1fSDhRrTSQcRAwBK" +
        "6jvlkHNe7X6O2KBYsG0FQ8Y8+TBjFn+Lt35blhMVQGzBBY2cS2FSLR0gf0ZDeITsiN07y2hSEX7G8zqqsGfFefWTAkM1" +
        "yxYLU8InhQ7/wsPRT6y7pHhRwXQwQ97O6cyC5WmvRjZ00PpYJvOWIcO2r3klnsY8suSLCZcINhSB54eAnB7DAhlqDOF3" +
        "jfszPQD/oQKBgQDirbmiPzTxpY4JdRZv84+Hz7N+U0MNFNcqr2W2W4txoaw4FST3M3oLRKKTszdZn7Xrhfiro7gSYpBn" +
        "uUwg76gqTVdPEbDkr7oT41C7Hoap+vzMCu8D29087JdliqaIN1acL4+02gxroWoqNRryWNXJpL2qMhFmazsDHfzKVlV7" +
        "2QKBgQD/SSjxdAeLLq9KW9m36meCGx6/IYUKM/RIg1i3OLN9N7aeBOUM1o1Hm0oVzRquFKoyzrKkVBZsErPvECeGolLp" +
        "vOBZjAeWYpEi63+XNr2FKxwolv7SvUc4ZhB4r2OgwExDvySlFjPXeL4eJHSSqLrwNSPtkBnpX9s7YLI6fTiGswKBgEa7" +
        "cut/0aN9x36H/MJeO/FjDF1k2c1hLWryZEis9Cw3CKhPYMOKWpDdj+WKzMC4p2mg2mGkqrGB9BGJromwfscEbzQLDyms" +
        "8+F00yIwelDcMrnwx3hqyPRT10ImK6Thr7L43FzQlYOYUKpu+8OXmM5dC5nqGafd2gI0/0ab/fyxAoGAXQz9r4Trev/5" +
        "RNFV+oOmVvYrrt847w8g6410uNQiGHJGTjLaimNp+7/OsUOhhfJiV0KgOuWrhpkKnQj2X0yrjCccX4d6/IXRATl1uFhr" +
        "nC6qhOEE4Su82gHZ3yOO3Pk60zbI1KPTIacRJUuEcjCucv/rqJvt1fLqpioIzOj3waECgYBLPqqESo+tdS3T3NJdJRln" +
        "qSBd7YF0tGbhzJPBx0WaxQ+YpXijK1e32kF9X1MClD+Y/YaGH+L8o3VWgxuIm9pDAX92aOxQ5yR6TYHdITjO9q/mrT8Y" +
        "poD4N0NUlrbaBu1wTVb4Fm5BMj+ZcWMCtO8j5mldcnrr07YMS+0weFMlQQ=="

    private const val OTHER_PKCS8 =
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCz3XPIzTJDpiEtDmBeX+AoveRc4HBIQeHAQ3M1rcm0" +
        "HPzLhqoIsreS1v48nQztSTwKSWTbsmz2RgNFfi75XLeM1qQrs9W3JN1sj5pkPP3ukawTAKipiQ4rrSqZLXwSTuIM6fJP" +
        "fAmvMg6qdxwl2Irtoieg4WctUs2bLlxsVrOErMcxuZDXg/Vx90TIySJDxlhExdrWnOTCHclHTZGgBWBYZNq86DYd8K70" +
        "6KedioXcsL7+eSN2LdChlZbbGD8GTG/uZD3NEgkgsgv3G4aFRfuGt6D9VmcxFr00yR0sg0vYDj3+f2HPK+FvfqRqLQNI" +
        "w6Lf7jRfC1Ml2Jo8/BVD7Xn1AgMBAAECggEAWayu1e3sQgsZXk/dHyBY76chLGcfw/7I0WUvkxM2zaxoIwbcTmLgIH89" +
        "GTZJ5CIPo6dM+DYAmlZ0uhh7zgp6XucCyeEqy9k+5inAlXpNNjz9mCnLbV8uJ/t5kg453hzjGgIns5ZJc8YWxsmEyJ+q" +
        "QGkIre7DVLcEWHqoTMF7VklCPHOcGY9706Ps6T7g54+XWgrvNdS2owRGz+QnjvuFs2x4sg097MuwUiqPib16jPvy6VoG" +
        "SplBO4heB5saEyO7a3uUPRP52u35FoE3xqaIFDPFcHqgksKWMfHpUpG41nWjJ3SPE96Cd2MZSN3y/7pdKnDgRugulg0t" +
        "an8bOnrxjwKBgQDXEnR3hsdpOd0FivjtFHYphjBy82x6e1ukeG9O/Mnx9LV8cyr+I2AQy4qEWQLKyS6iLT+3nNSfeYa2" +
        "r0yCd7OdqcOdhsh4ma14+8zygf1S/MJjSaekgut2rqfRzRTR009b1mzf9bgCIexatZVMRxiiASRHj0s8+yXfQrDVfEvq" +
        "awKBgQDWF9X6Co0cy3ZicS8nPT9eo0zna9Fe6f+PAxx9MbtceLRgtXYIBnYUiyHJxo6tkbdN4XZpHRqXxG/n7IM/PpPB" +
        "culwBLk+PRjrzzzGcmMzd/lnda9W/7yJuSdaQ1jfbHSwu8j7EyXXoiz1WAmjfg8kOwI0fIpi9FJ7vMA/y3gFHwKBgH72" +
        "RgrJZa6YmgFLqOdLzPV2YeN6D+++IrtU3WCjmhNbgkeVNSwRdgR0I7E9WoibewwB6jtaOapq8zulAGWEhGPuc6vqhS2s" +
        "ituAydvfIMx8qcQzFuPm5VmKgUc46bF0LMTqMBuF0rpvjDeAOkJtNf1s7x3PWXsGR7UkiX99gNNBAoGBALEYCG0Lu0x9" +
        "VRD7NRkNRdT/2cZ4XjlX8IiY90DsGWLViceRcvASgCxgJnPk5fLXXTxz6uHqLCwsVrEO6EYxekGDz2tUzPKZ0XqF82zo" +
        "A/z4Gfsl0wNxCcEWwmGc4e/2o9Ppkcd2QFBNm0jbKSXvSZEbqqhF+KcAGRa3vINIyJ/bAoGAZNmiNLuPN2wpqzYRIgen" +
        "Gr0KQKI5fNHLC77Wny81nfWNG0Yz0nU8szkdN0Ys2WHuUTqd7KdquKvgX9xM0aPTbfyex13Z1SBmDeRRTTgM9xK5ilZC" +
        "Fhz993mSgNZxSgO0LeG873njVxH+FSgi9t5DrP+DGMOrPCohuLYjHNkY9XA="
}
