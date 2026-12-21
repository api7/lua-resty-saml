use Test::Nginx::Socket::Lua;

log_level('info');
no_long_string();
repeat_each(1);
no_shuffle();
plan 'no_plan';

my $pwd = `pwd`;
chomp $pwd;

add_block_preprocessor(sub {
    my ($block) = @_;

    if ((!defined $block->error_log) && (!defined $block->no_error_log)) {
        $block->set_value("no_error_log", "[error]");
    }

    if (!defined $block->request) {
        $block->set_value("request", "GET /t");
    }

    my $main_config = $block->main_config // <<_EOC_;
    env SAML_DATA_DIR=./;
_EOC_

    $block->set_value("main_config", $main_config);

    my $http_config = $block->http_config // <<_EOC_;
    lua_package_path '$pwd/lua/?.lua;$pwd/deps/share/lua/5.1/?.lua;$pwd/t/?.lua;;';
    lua_package_cpath '$pwd/?.so;;';

    init_by_lua_block {
        saml = require "saml"
        local err = saml.init({ debug = true, data_dir = os.getenv("SAML_DATA_DIR") })
        if err then assert(nil, err) end

        SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
        FAILURE = "urn:oasis:names:tc:SAML:2.0:status:Requester"

        KEY_PEM = [[-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDYYOJFazEru+eF
1bGFzH8xuC2clcWjnpIvXf5Jrseg7gfMh0nMM83OddLWB2Er+RWmVj361qaQR35p
JHGm3hFw20b2S+zBPxA6LCrHJ7vD/kOKEiDKxU3Ls5QK9+fTHFXIbpDtGAuISmmc
eWNaTZPIMdxPlpKYIyNJIUc2RxSREjsGlsrWWEtsroMjxpaHNNupadRUmkHXvZsC
EAsi3penjfZxG6v9R22tBwJxgj/ceXZwtTQJ7tuNtthv+kWP6/Q9owHW3uGL8Bin
46GRqAfHSGC64No+NwETF5iuephkIggtbvrlazTdPwu8Ddl8l4I1QfYmNxKPxnzJ
7pDwvBeRAgMBAAECggEAFkMTjKZcav48cg/cIaK6VGx5XuKm8LBcJHz0cHLHzbYn
vcKOlHChBFSpgkVEmWBZeqFlY5Upkm8Uoa8y9ULkQvsAiE8j9vbszbtlFFPxdNcI
bmBymMIngKWDfgRnCNiht8suZIJkj1tulb+EehJAuehtXQ/mGbqFwxymJb627jzk
MJ5bDsaVeBNu4gBQAp0USzreMO3AN9YxXmcJapZ5Bdc8avQzhzWRxNNJxtp6Uw56
cviuDxg7OJCaEHhUBFiDVu4O2HmrS/XdYUAwFcRO1hY/JfcaJ3DOHOl6y5eoRHwC
kMb8DhT/qECJ9rWc+APdUqiY1ag0Kq9BcRxkEGlcMQKBgQD32hzAPpuwW9Z0M9qd
x70PPkrJD8jgIprC92DHpHfztiZ2ctH3WxupH7UtZfI8tSVzh7WhWPPtrQ01ZcFh
ZPsFN74c7pWtW+JSm0pvDCQQG5qX9eJLna8GeI6f3hpM+u8pXr6p2ZQJGnjlGZfc
VNfJhvqCVH7hiG9fdAavsH1dKQKBgQDffeUD7x8I3ARbiZqDgANA9HqJi1ffhqFZ
xTWKLtr8NCPS8X+DvFrUDlGhBoDY7IGZhDhmBcb8/v7Kke3GT0/mff8GFsj9TUqh
fgzDxj5I/9HEjBKgpAG1J4B87QYZueLriMfX5Ff2wmCeqCwF4ftfjZVU9izyIa7B
hKYubQBMKQKBgQDslAk1h41cfYzqRkS6rllMH42K9cIsD1viFfcPGXJV8twr29WH
YjO470clGlZqlA43hKZeaGYNzEz7VzGLIbRpepfBTgsY+sfBSfF2pgQWTAL4Yf+r
ZcwXRSP+fSZlrHB08LbVsZWYSuhy5kcKTQHcnzanCLhD1tNYLYvkT3aaYQKBgQDK
c3nMuYUMenn8DceJTaIk6hJCnJZqZsOs1UdtuIooona9NITFag+BPsNVMdXwKzYv
QaXxTVR3g+p8x/pzhQ8lBYfKFUPWqXhsmAmqIt/zMsHr4NNS756YYoMzJ2c6ULgt
ksctW60PW/84WbEfVxll8pSO1T3bzQVISghbz+PQGQKBgQCEptD2bKHhF8RzRyfC
QXydnF7O6GEK3au3OKPb6BsLwJpTP2Wc1feTcg/lzCS5eUhNMxPv+4Ua7SLiF4li
vnI8SyPV2nGlsjna9maSkBq01YrLEMsPPSqw01Nf4W5jtUgk+jbZt9K3SrvTGzpJ
/2lpqvTIUUQTrTJNL6GZUBY1/Q==
-----END PRIVATE KEY-----]]

        CERT_PEM = [[-----BEGIN CERTIFICATE-----
MIIDFTCCAf2gAwIBAgIUC9GZCQFhxDfguRhTjIcG/LxOZMQwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPaWRwLmV4YW1wbGUuY29tMB4XDTI2MDgxMDExMDkwNFoX
DTM2MDgwNzExMDkwNFowGjEYMBYGA1UEAwwPaWRwLmV4YW1wbGUuY29tMIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2GDiRWsxK7vnhdWxhcx/MbgtnJXF
o56SL13+Sa7HoO4HzIdJzDPNznXS1gdhK/kVplY9+tamkEd+aSRxpt4RcNtG9kvs
wT8QOiwqxye7w/5DihIgysVNy7OUCvfn0xxVyG6Q7RgLiEppnHljWk2TyDHcT5aS
mCMjSSFHNkcUkRI7BpbK1lhLbK6DI8aWhzTbqWnUVJpB172bAhALIt6Xp432cRur
/UdtrQcCcYI/3Hl2cLU0Ce7bjbbYb/pFj+v0PaMB1t7hi/AYp+OhkagHx0hguuDa
PjcBExeYrnqYZCIILW765Ws03T8LvA3ZfJeCNUH2JjcSj8Z8ye6Q8LwXkQIDAQAB
o1MwUTAdBgNVHQ4EFgQUlbLjSTfPYYltgF5anYLJxHTRS/owHwYDVR0jBBgwFoAU
lbLjSTfPYYltgF5anYLJxHTRS/owDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0B
AQsFAAOCAQEAjCv57yzpZMReoVJaZor6NGd5kcf8DfI2LLWJ4MGXzq/6kZLYy+Op
M1CxHA2wnxFmqcVmEra0zi2H2PkbM9p3oPK3upPdrL/ke2dIChP1yokaQoW9f2bY
K2INu9LIVuSD8hOUHDXPiH4Smt91V0GfrFHcxysfm97Y+TC+84grwcFE3JiRgfF+
WYG9w8xaCTTorUKUGum8/5beRd8qNCxVnh4Ke5vaRaUj28MbqLSQp1dvm0cqe+4d
kna+UpbWKQOQ8uAAtFIH+bX2uh8NbCBfATfwEMYzAffGKkmRkkoQHNv0Uf5uIduu
GnHKA3uj9HpsS6fAxHNPPvWxRjO67Xj8Yw==
-----END CERTIFICATE-----]]

        -- A key the IdP never held, and the RSA moduli of both keys.
        OTHER_KEY_PEM = [[-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQClUqg6P064/kFp
zwXzxLWwwKHAuTjZ/k4icXX0bxJcXPOQGWr4DqIEYIW2PTnKHf39hOv8KyUXa8gg
3haGQw9IcV10ptYMXEKWz/PM5H1O7grBjPuBfnZW1jV4KWV0lIhx+6XgvMkWy9yg
mEUJSMT9YLcuHOUdH471Zzf4y8S/WsVFtK0b97i3txdc3i3iDHYuRJu/h+qcW3B2
XiLBoTsqTkX0sUEHlDD8AgdZcTRvFFWNitAOohB3UhLpWVc1MxMqLMURGh8VMfIa
aykkGpuP1Hbdy8li8m9nZuXBSt8Nw9q+u52f6vOmLGrIwKjrYvk4bTlPyYvXmD+6
5TYbsfZrAgMBAAECggEARs0udLuWGE3zb8AUmYBeG5Nz8pigi2OIzOFwlb1XzKyW
Ntlb4V5K7rrzqMdxz2im1QMvGXDU0sH7FHBojxl7GxhJ4OJuex6r+fCXReF49Oun
OZsKPzwMrEXS4mJAK/xMrxwJv0S6jgPCuhhcQIykqKrZ6GrBiIZycBDDfM6vtQ8X
hRnvuY+EEsURvqcQ5WoRr8ciDJrVLj0fcIa+R1m8Ndf5hXnYG0SKjs4idNOt4spR
YRFjku3T7Xypd51IxcDuokFAphQ5cFhHFjwEwWKwgW+TsdUIZpWCj8vTJp91SAf1
INpyi8rqbvmlq4+qbSgRLDBZuKBzcWGCk0H1OIe4IQKBgQDON1VMfzhCaxPTYSZN
Bz3qJtzWYAinvNqeMO6lM+45PMg33au62M07FjhwspDyRJtMbve8xBdhy3+k4xJO
e3B5MuwaZLbPxTX5y136cF/6nkZXhB57kODlYg6irZiQicHr0T+vw2L160N/fkIn
yQWdfweVzYAjFRIWki/0tmgHcQKBgQDNPAToT3s/zsZ8fZgo1WFQBebrdKsI9oWc
45ewSKl65REXvGHu4cyET2vCDyfQyYYDZ/k78yiYlhce5aUKgP5ZitKj/BIHDz7q
FZ2KhRIlXuW4O7naNwoFp1cDTsbpd+kvvlK3eHXNPmOG+dogFDalSHJPAwv6ep+X
Mn/ImfRFmwKBgQDFoEPP7vAkvueeITGKipEskJf9nsVMs3G0PuLGUhFQq06aM4d7
poBwyufGIWtFsrg+NO6Y6jgaUeL/S1pk+mmczU92L+T/E1maDer/sqhYz0xMXOK1
uu+9BQ9PmhxnEI5XCA8Hy7FQSmpCieauqDkIahAD4ZCWjn/qP6lT1We3EQKBgFEm
Dyav7qKvJqoomtZicITMoJ6u1cXIe9Ip51trj5+pHRYOhYaHv279XDUx+uNCG3wT
S2fZ4E5c4i10TcqWcHuFOX5fd91UuOKjw1P3A9LE7/3ll7nhk1Pi87O6HUpJAGnB
TkF/Hs0VgxLmjcmrVGQL/i6hnMXgYGPPMtlljkFLAoGAYRJzGFMMuElI5ZM2s+gw
Hy9072gKzlOEu7jb1L7hEIO2mQffEg+WGmpu7fppjvS9z+rssYZC4Gjkc3jriBdJ
IyLi0YjZadeMScQYDMmtVYg7VJJqjkqoVErGr61fWXh5BWXLX+mX4y9Fc6ukk1dP
HKRpWAf2zbYBp2PwF2Wc3MI=
-----END PRIVATE KEY-----]]

        OTHER_MODULUS = "pVKoOj9OuP5Bac8F88S1sMChwLk42f5OInF19G8SXFzzkBlq+A6iBGCFtj05yh39/YTr/CslF2vIIN4WhkMPSHFddKbWDFxCls/zzOR9Tu4KwYz7gX52VtY1eClldJSIcful4LzJFsvcoJhFCUjE/WC3LhzlHR+O9Wc3+MvEv1rFRbStG/e4t7cXXN4t4gx2LkSbv4fqnFtwdl4iwaE7Kk5F9LFBB5Qw/AIHWXE0bxRVjYrQDqIQd1IS6VlXNTMTKizFERofFTHyGmspJBqbj9R23cvJYvJvZ2blwUrfDcPavrudn+rzpixqyMCo62L5OG05T8mL15g/uuU2G7H2aw=="

        IDP_MODULUS = "2GDiRWsxK7vnhdWxhcx/MbgtnJXFo56SL13+Sa7HoO4HzIdJzDPNznXS1gdhK/kVplY9+tamkEd+aSRxpt4RcNtG9kvswT8QOiwqxye7w/5DihIgysVNy7OUCvfn0xxVyG6Q7RgLiEppnHljWk2TyDHcT5aSmCMjSSFHNkcUkRI7BpbK1lhLbK6DI8aWhzTbqWnUVJpB172bAhALIt6Xp432cRur/UdtrQcCcYI/3Hl2cLU0Ce7bjbbYb/pFj+v0PaMB1t7hi/AYp+OhkagHx0hguuDaPjcBExeYrnqYZCIILW765Ws03T8LvA3ZfJeCNUH2JjcSj8Z8ye6Q8LwXkQ=="

        function saml_ctx()
            local key = assert(saml.key_read_memory(KEY_PEM, saml.KeyDataFormatPem))
            saml.key_add_cert_memory(key, CERT_PEM, saml.KeyDataFormatCertPem)
            local cert = assert(saml.key_read_memory(CERT_PEM, saml.KeyDataFormatCertPem))
            local mngr = assert(saml.create_keys_manager({ cert }))
            saml.key_add_ca_memory(mngr, CERT_PEM)
            local transform = saml.find_transform_by_href(
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
            return key, mngr, transform
        end

        function sign(key, transform, xml)
            local out = assert(saml.sign_xml(key, transform, xml,
                { id_attr = "ID", insert_after = { saml.XMLNS_ASSERTION, "Issuer" } }))
            return (out:gsub("<%?xml.-%?>%s*", ""))
        end

        function response(status, id, body)
            return string.format('<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>' ..
                '<samlp:Status><samlp:StatusCode Value="%s"/></samlp:Status>%s</samlp:Response>',
                id, status, body)
        end

        function assertion(id, name_id, extra)
            return string.format('<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ' ..
                'ID="%s" Version="2.0" IssueInstant="2026-07-21T00:00:00Z">' ..
                '<saml:Issuer>https://idp.example.com</saml:Issuer>' ..
                '<saml:Subject><saml:NameID>%s</saml:NameID></saml:Subject>%s</saml:Assertion>',
                id, name_id, extra or "")
        end

        function attribute(name, value)
            return string.format('<saml:AttributeStatement><saml:Attribute Name="%s">' ..
                '<saml:AttributeValue>%s</saml:AttributeValue>' ..
                '</saml:Attribute></saml:AttributeStatement>', name, value)
        end

        function submit(mngr, xml)
            return saml.binding_post_parse(saml.base64_encode(xml), function(_) return mngr end)
        end

        -- Replace a signature's KeyInfo with a bare RSA KeyValue. KeyInfo
        -- sits outside what the signature covers, so the signature holds.
        function key_value(xml, modulus)
            local out, n = xml:gsub("<KeyInfo>.-</KeyInfo>", function()
                return "<KeyInfo><KeyValue><RSAKeyValue><Modulus>" .. modulus ..
                    "</Modulus><Exponent>AQAB</Exponent></RSAKeyValue></KeyValue></KeyInfo>"
            end)
            assert(n == 1, "expected one KeyInfo, got " .. n)
            return out
        end

        -- Signature shapes sign_xml cannot build are pre-signed with the key
        -- above and kept under t/fixtures.
        function fixture(name)
            local f = assert(io.open("$pwd/t/fixtures/" .. name, "r"))
            local xml = f:read("*a")
            f:close()
            return xml
        end

        -- A key with a certificate a CA issued, like any public TLS
        -- certificate. sign() embeds the certificate in KeyInfo.
        function leaf_key()
            local key = assert(saml.key_read_memory(fixture("public-root-leaf.key"), saml.KeyDataFormatPem))
            saml.key_add_cert_memory(key, fixture("public-root-leaf.pem"), saml.KeyDataFormatCertPem)
            return key
        end

        function nested_xpath(depth)
            local expr = "true()"
            for _ = 1, depth do
                expr = "count(//node()[" .. expr .. "])&gt;0"
            end
            return expr
        end

        -- an unsigned Response whose only Reference has this URI and these
        -- transforms, and how long it took to refuse
        function timed_identity(uri, transforms, pad)
            local xml = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ' ..
                'xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ' ..
                'ID="resp-1" Version="2.0" IssueInstant="2026-07-21T00:00:00Z">' ..
                '<saml:Issuer>https://idp.example.com</saml:Issuer><ds:Signature><ds:SignedInfo>' ..
                '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>' ..
                '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>' ..
                '<ds:Reference URI="' .. uri .. '">' .. transforms ..
                '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>' ..
                '<ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo>' ..
                '<ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>' ..
                '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>' ..
                '</samlp:Status>' .. (pad or "") .. '</samlp:Response>'

            local _, mngr = saml_ctx()
            return timed(mngr, xml)
        end
        -- an assertion of about 350 KB, for work that grows with the document
        function big_assertion()
            return '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ' ..
                'ID="a1" Version="2.0" IssueInstant="2026-07-21T00:00:00Z">' ..
                '<saml:Issuer>https://idp.example.com</saml:Issuer><saml:AttributeStatement>' ..
                string.rep('<saml:Attribute Name="a"><saml:AttributeValue>x</saml:AttributeValue></saml:Attribute>', 4000) ..
                '</saml:AttributeStatement></saml:Assertion>'
        end
        function timed(mngr, xml)
            ngx.update_time()
            local start = ngx.now()
            local result = identity(mngr, xml)
            ngx.update_time()
            return result .. ", under a second: " .. tostring(ngx.now() - start < 1)
        end

        -- The identity read back is only ever the genuinely signed subject or
        -- nil; a forged admin identity must never surface.
        function identity(mngr, xml)
            local doc, err = submit(mngr, xml)
            if err then return "err: " .. err end
            return "name_id: " .. tostring(saml.doc_name_id(doc))
        end
    }
_EOC_

    $block->set_value("http_config", $http_config);
});

run_tests();

__DATA__

=== TEST 1: assertion-level signature over the single assertion is trusted
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local signed = sign(key, transform, assertion("a1", "signed@example.com"))
            ngx.say(identity(mngr, response(SUCCESS, "resp-1", signed)))
        }
    }
--- response_body
name_id: signed@example.com



=== TEST 2: a forged assertion in front of the signed one is dropped, not read
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local signed = sign(key, transform, assertion("a1", "signed@example.com"))
            local forged = assertion("a2", "admin@target.com")
            ngx.say(identity(mngr, response(SUCCESS, "resp-1", forged .. signed)))
        }
    }
--- response_body
name_id: signed@example.com



=== TEST 3: a whole-response signature covering the assertion is trusted
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local resp = response(SUCCESS, "resp-1", assertion("a1", "signed@example.com"))
            ngx.say(identity(mngr, sign(key, transform, resp)))
        }
    }
--- response_body
name_id: signed@example.com



=== TEST 4: a signed non-success response with no assertion reads its status
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local signed_resp = sign(key, transform, response(FAILURE, "resp-1", ""))
            local doc, err = submit(mngr, signed_resp)
            if err then ngx.say("err: ", err) else ngx.say("status: ", saml.doc_status_code(doc)) end
        }
    }
--- response_body
status: urn:oasis:names:tc:SAML:2.0:status:Requester



=== TEST 5: a forged assertion whose Advice holds a signed inner response is dropped
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local inner = sign(key, transform, response(FAILURE, "inner", ""))
            local forged = assertion("a1", "admin@target.com",
                "<saml:Advice>" .. inner .. "</saml:Advice>")
            ngx.say(identity(mngr, response(SUCCESS, "outer", forged)))
        }
    }
--- response_body
name_id: nil



=== TEST 6: a signed success response with no assertion yields no identity
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            ngx.say(identity(mngr, sign(key, transform, response(SUCCESS, "resp-1", ""))))
        }
    }
--- response_body
name_id: nil



=== TEST 7: a nested non-success status in Extensions cannot smuggle an identity
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local inner = sign(key, transform, response(FAILURE, "inner", ""))
            local ext = '<samlp:Extensions>' ..
                assertion("ext", "irrelevant@example.com", "<saml:Advice>" .. inner .. "</saml:Advice>") ..
                '</samlp:Extensions>'
            local outer = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="outer" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>' ..
                ext ..
                '<samlp:Status><samlp:StatusCode Value="' .. SUCCESS .. '"/></samlp:Status>' ..
                assertion("a1", "admin@target.com") ..
                '</samlp:Response>'
            ngx.say(identity(mngr, outer))
        }
    }
--- response_body
name_id: nil



=== TEST 8: a forged assertion under a nested Response cannot shadow the signed one
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            -- the genuine, signed assertion sits directly in the outer response
            local signed = sign(key, transform, assertion("a1", "signed@example.com"))
            -- a forged assertion is a direct child of a nested Response hidden in
            -- Extensions, first in document order
            local nested = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="nested" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>' ..
                '<samlp:Status><samlp:StatusCode Value="' .. SUCCESS .. '"/></samlp:Status>' ..
                assertion("forged", "admin@target.com") .. '</samlp:Response>'
            local ext = '<samlp:Extensions>' ..
                assertion("ext", "irrelevant@example.com", "<saml:Advice>" .. nested .. "</saml:Advice>") ..
                '</samlp:Extensions>'
            local outer = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="outer" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>' ..
                ext ..
                '<samlp:Status><samlp:StatusCode Value="' .. SUCCESS .. '"/></samlp:Status>' ..
                signed ..
                '</samlp:Response>'
            ngx.say(identity(mngr, outer))
        }
    }
--- response_body
name_id: signed@example.com



=== TEST 9: a whole-response signature covers every assertion it carries
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local a1 = assertion("a1", "signed@example.com", attribute("email", "signed@example.com"))
            local a2 = assertion("a2", "signed@example.com", attribute("role", "admin"))
            local signed = sign(key, transform, response(SUCCESS, "resp-1", a1 .. a2))
            local doc, err = submit(mngr, signed)
            if err then
                ngx.say("err: ", err)
            else
                local attrs = saml.doc_attrs(doc)
                ngx.say("name_id: ", saml.doc_name_id(doc),
                    ", email: ", attrs.email, ", role: ", attrs.role)
            end
        }
    }
--- response_body
name_id: signed@example.com, email: signed@example.com, role: admin



=== TEST 10: an assertion-level signature cannot vouch for a second assertion's attributes
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local signed = sign(key, transform, assertion("a1", "signed@example.com"))
            local forged = assertion("a2", "admin@target.com", attribute("role", "admin"))
            local doc, err = submit(mngr, response(SUCCESS, "resp-1", signed .. forged))
            if err then
                ngx.say("err: ", err)
            else
                local attrs = saml.doc_attrs(doc)
                ngx.say("name_id: ", tostring(saml.doc_name_id(doc)),
                    ", role: ", tostring(attrs.role))
            end
        }
    }
--- response_body
name_id: signed@example.com, role: nil



=== TEST 11: an assertion carrying Advice is trusted, its Advice is not read
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local advice = "<saml:Advice>" .. assertion("adv", "advice@example.com") .. "</saml:Advice>"
            local signed = sign(key, transform, assertion("a1", "signed@example.com", advice))
            ngx.say(identity(mngr, response(SUCCESS, "resp-1", signed)))
        }
    }
--- response_body
name_id: signed@example.com



=== TEST 12: a signed assertion parked in Extensions cannot cover the read assertion
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            -- a genuine assertion the attacker owns, parked where no reader looks
            local stolen = sign(key, transform, assertion("stolen", "attacker@example.com"))
            local outer = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="outer" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>' ..
                '<samlp:Extensions>' .. stolen .. '</samlp:Extensions>' ..
                '<samlp:Status><samlp:StatusCode Value="' .. SUCCESS .. '"/></samlp:Status>' ..
                assertion("a1", "admin@target.com") ..
                '</samlp:Response>'
            ngx.say(identity(mngr, outer))
        }
    }
--- response_body
name_id: nil



=== TEST 13: a LogoutResponse status is read from the root message
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local logout = '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-1" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>' ..
                '<samlp:Status><samlp:StatusCode Value="' .. SUCCESS .. '"/></samlp:Status>' ..
                '</samlp:LogoutResponse>'
            local doc, err = submit(mngr, sign(key, transform, logout))
            if err then
                ngx.say("err: ", err)
            else
                ngx.say(saml.doc_root_name(doc), ": ", saml.doc_status_code(doc))
            end
        }
    }
--- response_body
LogoutResponse: urn:oasis:names:tc:SAML:2.0:status:Success



=== TEST 14: a non-Response root cannot smuggle identity from a nested Response
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            -- a genuinely signed assertion for a low-priv identity sits in a
            -- nested Response beside a forged high-priv one, all wrapped in an
            -- ArtifactResponse whose own status is Success
            local stolen = sign(key, transform, assertion("stolen", "attacker@example.com"))
            local forged = assertion("forged", "admin@target.com", attribute("role", "admin"))
            local nested = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="nested" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>' ..
                '<samlp:Status><samlp:StatusCode Value="' .. SUCCESS .. '"/></samlp:Status>' ..
                forged .. stolen .. '</samlp:Response>'
            local art = '<samlp:ArtifactResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="art" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>' ..
                '<samlp:Status><samlp:StatusCode Value="' .. SUCCESS .. '"/></samlp:Status>' ..
                nested .. '</samlp:ArtifactResponse>'
            local doc, err = submit(mngr, art)
            if err then
                ngx.say("err: ", err)
            else
                local attrs = saml.doc_attrs(doc)
                ngx.say("root: ", saml.doc_root_name(doc),
                    ", name_id: ", tostring(saml.doc_name_id(doc)),
                    ", role: ", tostring(attrs and attrs.role))
            end
        }
    }
--- response_body
err: signature does not cover the message



=== TEST 15: a nested status earlier in the document is not the root status
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            -- a failure status sits in Extensions, ahead of the root's own
            local ext = '<samlp:Extensions>' ..
                assertion("ext", "irrelevant@example.com",
                    "<saml:Advice>" .. response(FAILURE, "inner", "") .. "</saml:Advice>") ..
                '</samlp:Extensions>'
            local outer = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="outer" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>' ..
                ext ..
                '<samlp:Status><samlp:StatusCode Value="' .. SUCCESS .. '"/></samlp:Status>' ..
                assertion("a1", "signed@example.com") ..
                '</samlp:Response>'
            local doc, err = submit(mngr, sign(key, transform, outer))
            if err then ngx.say("err: ", err) else ngx.say("status: ", saml.doc_status_code(doc)) end
        }
    }
--- response_body
status: urn:oasis:names:tc:SAML:2.0:status:Success



=== TEST 16: one signature covering two assertions keeps both
--- config
    location /t {
        content_by_lua_block {
            local _, mngr = saml_ctx()
            local doc, err = submit(mngr, fixture("multi-reference.xml"))
            if err then
                ngx.say("err: ", err)
            else
                local attrs = saml.doc_attrs(doc)
                ngx.say("name_id: ", tostring(saml.doc_name_id(doc)),
                    ", dept: ", tostring(attrs.dept), ", role: ", tostring(attrs.role))
            end
        }
    }
--- response_body
name_id: first@example.com, dept: eng, role: ops



=== TEST 17: an XPointer reference resolves like a barename one
--- config
    location /t {
        content_by_lua_block {
            local _, mngr = saml_ctx()
            ngx.say(identity(mngr, fixture("xpointer-reference.xml")))
        }
    }
--- response_body
name_id: signed@example.com



=== TEST 18: the issuer comes from the assertion, not the unsigned Response
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            -- the signature covers the assertion only, so the Response around
            -- it, its own Issuer included, is the attacker's to write
            local signed = sign(key, transform, assertion("a1", "signed@example.com"))
            local outer = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="resp-1" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z">' ..
                '<saml:Issuer>https://attacker.example.com</saml:Issuer>' ..
                '<samlp:Status><samlp:StatusCode Value="' .. SUCCESS .. '"/></samlp:Status>' ..
                signed .. '</samlp:Response>'
            local doc, err = submit(mngr, outer)
            if err then ngx.say("err: ", err) else ngx.say("issuer: ", tostring(saml.doc_issuer(doc))) end
        }
    }
--- response_body
issuer: https://idp.example.com



=== TEST 19: a whole-response signature still reads the assertion's issuer
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            -- both elements are covered here, so the choice between them is the
            -- library's rather than the signature's: it is the assertion that
            -- names the authority the identity comes from
            local outer = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="resp-1" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z">' ..
                '<saml:Issuer>https://broker.example.com</saml:Issuer>' ..
                '<samlp:Status><samlp:StatusCode Value="' .. SUCCESS .. '"/></samlp:Status>' ..
                assertion("a1", "signed@example.com") .. '</samlp:Response>'
            local doc, err = submit(mngr, sign(key, transform, outer))
            if err then ngx.say("err: ", err) else ngx.say("issuer: ", tostring(saml.doc_issuer(doc))) end
        }
    }
--- response_body
issuer: https://idp.example.com



=== TEST 20: a message carrying no assertion reads its own issuer
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local logout = '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-1" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>' ..
                '<samlp:Status><samlp:StatusCode Value="' .. SUCCESS .. '"/></samlp:Status>' ..
                '</samlp:LogoutResponse>'
            local doc, err = submit(mngr, sign(key, transform, logout))
            if err then
                ngx.say("err: ", err)
            else
                ngx.say(saml.doc_root_name(doc), " issuer: ", tostring(saml.doc_issuer(doc)))
            end
        }
    }
--- response_body
LogoutResponse issuer: https://idp.example.com



=== TEST 21: every assertion the readers consume reports its issuer
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local a1 = assertion("a1", "first@example.com")
            local a2 = (assertion("a2", "second@example.com")
                :gsub("https://idp.example.com", "https://other.example.com"))
            local doc, err = submit(mngr, sign(key, transform, response(SUCCESS, "resp-1", a1 .. a2)))
            if err then
                ngx.say("err: ", err)
            else
                ngx.say(table.concat(saml.doc_issuers(doc), ", "))
            end
        }
    }
--- response_body
https://idp.example.com, https://other.example.com



=== TEST 22: a message with no assertion of its own must be signed whole
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            -- the request carries no signature; the only one in the document
            -- belongs to an assertion parked in Extensions, which samlp
            -- accepts because it takes any other namespace
            local stolen = sign(key, transform, assertion("stolen", "attacker@example.com"))
            local logout = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-1" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z"><saml:Issuer>https://attacker.example.com</saml:Issuer>' ..
                '<samlp:Extensions>' .. stolen .. '</samlp:Extensions>' ..
                '<saml:NameID>victim@example.com</saml:NameID></samlp:LogoutRequest>'
            local doc, err = submit(mngr, logout)
            if err then
                ngx.say("err: ", err)
            else
                ngx.say("issuer: ", tostring(saml.doc_issuer(doc)),
                    ", name_id: ", tostring(saml.doc_name_id(doc)))
            end
        }
    }
--- response_body
err: signature does not cover the message



=== TEST 23: a logout request names its own subject, not one parked in Extensions
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local logout = '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' ..
                'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="lr-1" Version="2.0" ' ..
                'IssueInstant="2026-07-21T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer>' ..
                '<samlp:Extensions><saml:NameID>elsewhere@example.com</saml:NameID>' ..
                assertion("ext", "elsewhere@example.com",
                    "<saml:Advice><samlp:SessionIndex>elsewhere</samlp:SessionIndex></saml:Advice>") ..
                '</samlp:Extensions>' ..
                '<saml:NameID>victim@example.com</saml:NameID>' ..
                '<samlp:SessionIndex>s-1</samlp:SessionIndex></samlp:LogoutRequest>'
            local doc, err = submit(mngr, sign(key, transform, logout))
            if err then
                ngx.say("err: ", err)
            else
                ngx.say("name_id: ", tostring(saml.doc_name_id(doc)),
                    ", session_index: ", tostring(saml.doc_session_index(doc)))
            end
        }
    }
--- response_body
name_id: victim@example.com, session_index: s-1



=== TEST 24: a signature made with a key the message carries in KeyValue is refused
--- config
    location /t {
        content_by_lua_block {
            local _, mngr, transform = saml_ctx()
            local other = assert(saml.key_read_memory(OTHER_KEY_PEM, saml.KeyDataFormatPem))
            local signed = sign(other, transform, assertion("a1", "admin@target.com"))
            local forged = key_value(signed, OTHER_MODULUS)
            ngx.say(identity(mngr, response(SUCCESS, "resp-1", forged)))
        }
    }
--- response_body
err: signature does not match



=== TEST 25: the configured key still verifies a signature whose KeyInfo is a KeyValue
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local signed = sign(key, transform, assertion("a1", "signed@example.com"))
            ngx.say(identity(mngr, response(SUCCESS, "resp-1", key_value(signed, IDP_MODULUS))))
        }
    }
--- response_body
name_id: signed@example.com



=== TEST 26: a certificate in KeyInfo that chains to a root in the default trust store is refused
--- main_config
    env SAML_DATA_DIR=./;
    env SSL_CERT_FILE=t/fixtures/public-root-ca.pem;
--- config
    location /t {
        content_by_lua_block {
            assert(io.open(os.getenv("SSL_CERT_FILE"), "r"), "default trust store not set")
            local _, mngr, transform = saml_ctx()
            local signed = sign(leaf_key(), transform, assertion("a1", "admin@target.com"))
            ngx.say(identity(mngr, response(SUCCESS, "resp-1", signed)))
        }
    }
--- response_body
err: signature does not match



=== TEST 27: a certificate in KeyInfo that chains to a CA the keys manager trusts is refused
--- config
    location /t {
        content_by_lua_block {
            local _, mngr, transform = saml_ctx()
            saml.key_add_ca_memory(mngr, fixture("public-root-ca.pem"))
            local signed = sign(leaf_key(), transform, assertion("a1", "admin@target.com"))
            ngx.say(identity(mngr, response(SUCCESS, "resp-1", signed)))
        }
    }
--- response_body
err: signature does not match



=== TEST 28: any key the keys manager holds verifies, not only the first
--- config
    location /t {
        content_by_lua_block {
            local _, _, transform = saml_ctx()
            local idp = assert(saml.key_read_memory(CERT_PEM, saml.KeyDataFormatCertPem))
            local second = assert(saml.key_read_memory(fixture("public-root-leaf.pem"), saml.KeyDataFormatCertPem))
            local mngr = assert(saml.create_keys_manager({ idp, second }))
            local signed = sign(leaf_key(), transform, assertion("a1", "signed@example.com"))
            ngx.say(identity(mngr, response(SUCCESS, "resp-1", signed)))
        }
    }
--- response_body
name_id: signed@example.com



=== TEST 29: inclusive C14N with SHA-512 still verifies
--- config
    location /t {
        content_by_lua_block {
            local _, mngr = saml_ctx()
            ngx.say(identity(mngr, fixture("inclusive-c14n-sha512.xml")))
        }
    }
--- response_body
name_id: signed@example.com



=== TEST 30: a Reference with an XPath transform is refused
--- config
    location /t {
        content_by_lua_block {
            local _, mngr = saml_ctx()
            ngx.say(identity(mngr, fixture("xpath-transform.xml")))
        }
    }
--- response_body
err: signature does not match



=== TEST 31: a Reference with an XSLT transform is refused
--- config
    location /t {
        content_by_lua_block {
            local _, mngr = saml_ctx()
            ngx.say(identity(mngr, fixture("xslt-transform.xml")))
        }
    }
--- response_body
err: signature does not match



=== TEST 32: a Reference URI with an XPointer expression other than id() is refused
--- config
    location /t {
        content_by_lua_block {
            local _, mngr = saml_ctx()
            ngx.say(identity(mngr, fixture("xpointer-expression.xml")))
        }
    }
--- response_body
err: signature does not match



=== TEST 33: a Reference URI whose ID is not an NCName is refused
--- config
    location /t {
        content_by_lua_block {
            local _, mngr = saml_ctx()
            ngx.say(identity(mngr, fixture("barename-expression.xml")))
        }
    }
--- response_body
err: signature does not match



=== TEST 34: a nested XPath transform in an unsigned message is refused without being run
--- timeout: 120
--- config
    location /t {
        content_by_lua_block {
            ngx.say(timed_identity("", '<ds:Transforms>' ..
                '<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">' ..
                '<ds:XPath>' .. nested_xpath(5) .. '</ds:XPath></ds:Transform></ds:Transforms>'))
        }
    }
--- response_body
err: signature does not match, under a second: true



=== TEST 35: eight References of four transforms each still verify
--- config
    location /t {
        content_by_lua_block {
            local _, mngr = saml_ctx()
            ngx.say(identity(mngr, fixture("reference-caps.xml")))
        }
    }
--- response_body
name_id: signed@example.com



=== TEST 36: a ninth Reference is refused, even signed
--- config
    location /t {
        content_by_lua_block {
            local _, mngr = saml_ctx()
            ngx.say(identity(mngr, fixture("too-many-references.xml")))
        }
    }
--- response_body
err: signature does not match



=== TEST 37: a fifth transform in a Reference is refused, even signed
--- config
    location /t {
        content_by_lua_block {
            local _, mngr = saml_ctx()
            ngx.say(identity(mngr, fixture("too-many-transforms.xml")))
        }
    }
--- response_body
err: signature does not match



=== TEST 38: copies of a valid Reference in an unsigned message are refused without being digested
--- timeout: 120
--- config
    location /t {
        content_by_lua_block {
            local key, mngr, transform = saml_ctx()
            local xml = response(SUCCESS, "resp-1", sign(key, transform, big_assertion()))
            local ref = xml:match("<Reference .-</Reference>")
            xml = xml:gsub("<Reference .-</Reference>", function() return string.rep(ref, 2000) end, 1)
            xml = xml:gsub("<SignatureValue>.-</SignatureValue>", "<SignatureValue>AAAA</SignatureValue>")
            ngx.say(timed(mngr, xml))
        }
    }
--- response_body
err: signature does not match, under a second: true



=== TEST 39: a long transform chain in an unsigned message is refused without being run
--- timeout: 120
--- config
    location /t {
        content_by_lua_block {
            ngx.say(timed_identity("", '<ds:Transforms>' ..
                '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>' ..
                string.rep('<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>', 2000) ..
                '</ds:Transforms>', big_assertion()))
        }
    }
--- response_body
err: signature does not match, under a second: true
