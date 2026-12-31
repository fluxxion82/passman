package ai.passman.platform.transfer

import java.security.KeyFactory
import java.security.KeyPair
import java.security.interfaces.RSAPrivateCrtKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAPublicKeySpec
import java.util.Base64

/** Frozen suite-2 and JSON v1 envelopes for an empty vault and a one-file ZIP. The key is test-only. */
internal object LegacySyncEnvelopes {
    val keyPair: KeyPair by lazy {
        val factory = KeyFactory.getInstance("RSA")
        val privateKey = factory.generatePrivate(PKCS8EncodedKeySpec(decode(PRIVATE_KEY))) as RSAPrivateCrtKey
        val publicKey = factory.generatePublic(RSAPublicKeySpec(privateKey.modulus, privateKey.publicExponent))
        KeyPair(publicKey, privateKey)
    }

    fun suite2Vault(): ByteArray = decode(SUITE_2_VAULT)
    fun suite2Bundle(): ByteArray = decode(SUITE_2_BUNDLE)
    fun jsonV1Vault(): ByteArray = decode(JSON_V1_VAULT)
    fun jsonV1Bundle(): ByteArray = decode(JSON_V1_BUNDLE)

    private fun decode(encoded: String): ByteArray = Base64.getDecoder().decode(encoded)

    private const val PRIVATE_KEY =
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCvcBFDTZcE0PxL2xJy4ynibv41g8EaDKNzM8KIlP/4" +
        "Rpg60T1IPNE0Or6GcMBD8SD8RNSG0a47FuJMiI/GiRdqbeylvj10lCsT8Oh5fDfqk141qdJnIjMVSnjnblVhomijWal2" +
        "pZHy/u9SQFdmDfNcjZdyEn1XwaYuMGpAlFZhzIk2bloE5FSMpC9F9dKeDWDpNmG+ZmXgAgjnn8Y6XdREimkuG/iuSCIZ" +
        "Ryx4MWj6tob6wYIIJa0n7EAEBSUVra+995gO37aYR57dJF2JAg48NRNEmE3E2yXKSV1khBzitn30Hz6mfrgoXyv8G/hQ" +
        "ZPpeRe8HSDTJS8kkMHIjnRFxAgMBAAECggEAKRlO4f52R4mR4U9kBggTktk/sle4UBrv25gflZGaWZZoKTdFbPvaYqr0" +
        "YVheokwF1zNkumS6tVsKDrXbQL5y/trbmoRzrzDa2qQQQg2Ip+p4IogzIzgO0YkNw+HEHMhITSQ/H+1vwIZamGE8WEsi" +
        "XOdKuE1+kaVrAd0TtydJCUXW+HWymZqamHmJfumQm/o2iCa4u8ogZ884JASxWv1W9uL6FeGXjkCShzi0IXx/fNm9z6qN" +
        "zUJduIBhVAJqix5VzpCErx2qwL8ZWz7og2u1t5ZtNvkU5E66FSjaWneJfYWnPd6c80+DHrEaWtgbzgjl4TBNPdZJhJQQ" +
        "dYJVdYh0hQKBgQDO5Pq5zr18CDd6Y868hf4Sd8gCYZ5df+W31+/Al+xXgBPJgPbBzFqgeEB05nWqe7CKkGpR+ZTPz7Tf" +
        "ihpPKIyuLPDvF1FWY7KbRe2k2EpWCGt6tJatWtgzFmr3kfLs4vhPQwazVXIuZXYOSTp/1sty1/0dxVXpkV26EF+qKYC5" +
        "dwKBgQDZE8MtgRUeIYtFYAaUV6zR2M6vW2ZVvr5Kki7j6GWdtkZJFtlSkH0PDAEkWVjiAa3Z+eqlqeJEy0AZr/8JH8EH" +
        "wRvy7GlxyjPmwU/WP4/3PiPKVBuB4IWZ4XUOz5WS042/YeD9EdiGH3t/pO7uvkCsdOPhg0AwqJraiz127PTGVwKBgGCl" +
        "ShH95znHRNMhSHN8TCEoXv/txeJ7Wj2020QmM7r0E0ovuhTxduw7ADEbbp/Cw8cWivPcGI2ywxUhGAUeNgku6SVmyRIH" +
        "5GjwE4DLoH3r1Pku3qwAIbpLoJAhV08c/01XTAv9wCa4MpudzXvmRIdTKeP8SJOg2h2OhIGifYUlAoGAGUNGhKYwGfiX" +
        "Z7R8L4lgkG9l5lyBtVrkdHM8x8NFCCytU1Y4ZnZwR28DNwK66Fp/rA18tFjn/0+UHykvShWK9mcP5J6EyvxYO/OlYe61" +
        "x3VQ3vwY022YvsbRQ67+3j6GkY5Hi8wm4b0KN1mvgNNdXXShDJ6kusT0eJiZx5xeBDMCgYEAm33ghBakadxjMGrkL7Sd" +
        "0UfPlHkooFCr5nYUEqLdTKC7SNh43VkQwfVjJFGR6m0b4BGpgfTh/Ep8n86mngB6ZqNvuRjIhGgGPVsYlK5HhQCIC/gm" +
        "AqA2ggdK5HUwFHXS4yJQI+Dubw4ZDPAHB2OsR0+nuODnJr3veJun8Nn8P2Q="

    private const val SUITE_2_VAULT =
        "UE1OVgECAQBi+Ko1njdUh5UxGRe+UHnz5Y/XnHBA1ex/17mzTW94q2KPUf9/8fQ82D5Jx6XKHngDU7PCmwP8ceOA/cVD" +
        "YwvohpKFTNespkaaGS3HeDt/53SdIQCRaIfKysPM0EWo/PJOPydAKtUb7Q230c9uX0VSYtK3u31JZIA22Ib7mmhaHIZP" +
        "6CB6vlLlpC38pZCRfPuWsNod41OEbP3SW9vo6nW42JYMmErDE6rQHFSDtN5+J+tx/Szb3rrsTRkXdETVOqOSqPelvGsJ" +
        "JSqTBeRAuk8epphHJ82Pw03+vGrsITqV1WFIjPghCOsTwZnmu4SRILXP7o65o2EUQbNN6NCfyRInsyiaMFRKmXdI1RtM" +
        "HL3eptlAmLvh32xzkij86/mY"

    private const val SUITE_2_BUNDLE =
        "UE1OVgECAQBo51suLPeGg7pPQcpJ2xwDMqgLdmf6EV3moLb5yLAcNPkZ4xfSeUs0Zs5JP4rQV0WH7oGveti3CdYgnxLb" +
        "YlTGsCb5bcMOY7BKaL1OhfSw6cdjWVPf2jvD71G0VHMiSiV17EeVotAEKEncPPa6uJq4TO83C1kCd2Z7796NSMGmoo+A" +
        "B5kpWsGToLfkZ5k4ReX6bjkiRi7NWWYICjrqov82OowqC9H1hJ32TqlFq4m34HbBJt7Jl4quNGKdhg67jlZV1QGZ5UNv" +
        "WT82emWIB2kWGy0eV+RwGbVwR3CcnCgwZgAMjoPIjmy8PQ1yahu7VUsbA7iW0FEXcaLRFwUmpca6qkO4BQCW0fOQ2lkQ" +
        "Lggx2oIGLxKKq1e+10/u2Rl4KAJwvyvdv3M+sx77Fsy82sW5jEYd1tUZQaxf38HscijpRx6GKJDUSRJytRO0K/hN4KPk" +
        "+VYG6SOk38rXP+gkvMCLa2b87wAxk9+7dLxYcFFqktLilmqPTYg1272M95MhJgUYRQXltbB38Zv46zX5c8j1Keq2LY3V" +
        "o9KrTM6yoSUv3RAQCtQqZf2KHcUYoYWW11SL"

    private const val JSON_V1_VAULT =
        "eyJlbmNyeXB0ZWRNZXNzYWdlIjoiQ1VEU253V3IrcDRqL1ltWHhNRXVyZz09IiwiZW5jcnlwdGVkS2V5IjoiaXgyMmF0" +
        "bjN1aEZvQVdjSWNpWlBqZkFxdE9hbUNQMjBibGZPUi9VN1pEVE03OVFkU3ZEZTZDMDNKdk9wWERPMHFuYm1WTDdocWJK" +
        "UEh3UmVQNlJwdFlWRytXK2IxWUlFWDQ3VWpQdlJNWHFBU1o3bVFqY2NRVGo2ejNvZEM2ZXJOdlVzdFoydmpFd2JIZ0lv" +
        "NnkyOUVTTW0zNWMzOWE3MU4xcXkxbDd2Um1WTFFLZlo2UGZCbnBXQWdzUFlvQmRpWWlrb3l4Yk5yUXM3MGViMlpUeTRv" +
        "RCtHQlExTlJRd0RqQi9rMys4Nmh6RWdLQlgwaVViR0s4R0dCMERWV2lLYXZuQTB6bXNVRGdlU3VtZFZQbFc2bGd2ZkVj" +
        "aUpPdi9ndkxPSkVTTFlncmUvd25xRCtNRUJXTVpIS2hkb1dKWG1LcThCVHA4Qk90R1NvK1pKRmpjY0FnPT0iLCJpdiI6" +
        "IkFBQUFBQUFBQUFBQUFBQUFBQUFBQUE9PSJ9"

    private const val JSON_V1_BUNDLE =
        "eyJlbmNyeXB0ZWRNZXNzYWdlIjoiQ2dNeVd4Q1JaSm14L0V4UXZkWHdQZlRKblRVZTBtSlpWOEV1Ni9Ha2d3UjRuQzF6" +
        "RHFSZVNMeWNlNUV0Q2pCajdLWC80alcyV1Y1RkZxRU90SlNXMlY1U1lTdVRFbmg4MkQ4aVh5SUd4K2E1WnAyZzlObEJj" +
        "RVlDYWdHaTVxR0dhUksrTE1OcWx3ZjMzOGZrcVQ4UFAyU29mb2VKUDA5VkhFcHpJeE4wdUZkcGc1Vmx5T2Z0UDRoaHB3" +
        "c0dTOXNWdnR2cytaMFVPREpRcTdTNHh2MTZIZz09IiwiZW5jcnlwdGVkS2V5IjoiREFQRFBCdnc2aWZZWVY1OGVYRWJF" +
        "YVkrV0JYZXE5U1pXRkpkbS9RY2x0aTVyUkhqSG12cW40WjhEZVdjWVJia1JYY2lOcTUxenc3Tm1XL0FUZ3dJRVlLMzFB" +
        "UXdRNlM1SzZ6a2JGOVV0QmxOcE1sOUk3eDJYM2NMM0VxWUFlY1NBR3NGcWpNRTVJT0ZhWFI2cExlM2NUZW8zSGdnbG5p" +
        "OUlWODg1VzkyOXM5RHZNM2FmRkFPQ2d3QWpNT01jN3RvSFlwWmsxUzZGNm9PVEI2c25BSEo0UW9XaVlBQ25SQWhsdndN" +
        "V3M5L29lTGF1Smc5aE5FS0t1U0F6ZE9lNzNQa0gvM2wzVnBuUUx0VEV3Vm5IS1ZNUHNLNURJN1hQRmNvK3k0UXRjN1ox" +
        "YXpoclRsNGFIamhvL2dKWUFyMnlzSmZLakVqMTdnTWtkT0o5Z1FEQUE4ZWdBPT0iLCJpdiI6IkFBQUFBQUFBQUFBQUFB" +
        "QUFBQUFBQUE9PSJ9"
}
