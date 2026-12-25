# OpenID for Node.js

OpenID for Node.js is (yes, you guessed it) an OpenID implementation for Node.js. 

Highlights and features include:

- Full OpenID 1.0/1.1/2.0 compliant Relying Party (client) implementation
- Very simple API
- Simple extension points for association state

## Project status

OpenID 1.1 and 2.0 are legacy protocols that have been superseded by [OpenID Connect](https://openid.net/developers/how-connect-works/), which this library does not implement. Use this library if you need to talk to a provider that still speaks OpenID 1.1 or 2.0; for anything new, use OpenID Connect.

The library is maintained for security fixes and dependency updates. No new features are planned. To report a vulnerability, see the [security policy](SECURITY.md).

## Download

The library can be [reviewed and retrieved from GitHub](http://github.com/havard/node-openid).

## Installation

If you use [`npm`](http://npmjs.org), simply do `npm install openid`.

Otherwise, you can grab the code from [GitHub](https://github.com/havard/node-openid).

## Examples

Here's a very simple server using OpenID for Node.js for authentication:

```javascript
var openid = require('openid');
var relyingParty = new openid.RelyingParty(
    'http://example.com/verify', // Verification URL (yours)
    null, // Realm (optional, specifies realm for OpenID authentication)
    false, // Use stateless verification
    false, // Strict mode
    []); // List of extensions to enable and include


var server = require('http').createServer(
    function(req, res)
    {
        var parsedUrl = new URL(req.url, 'http://example.com');
        if(parsedUrl.pathname == '/authenticate')
        { 
          // User supplied identifier
          var identifier = parsedUrl.searchParams.get('openid_identifier');

          // Resolve identifier, associate, and build authentication URL
          relyingParty.authenticate(identifier, false, function(error, authUrl)
              {
                if (error)
                {
                  res.writeHead(200);
                  res.end('Authentication failed: ' + error.message);
                }
                else if (!authUrl)
                {
                  res.writeHead(200);
                  res.end('Authentication failed');
                }
                else
                {
                  res.writeHead(302, { Location: authUrl });
                  res.end();
                }
              });
        }
        else if(parsedUrl.pathname == '/verify')
        {
            // Verify identity assertion
            // NOTE: Passing just the URL is also possible
            relyingParty.verifyAssertion(req, function(error, result)
            {
              res.writeHead(200);
              res.end(!error && result.authenticated 
                  ? 'Success :)'
                  : 'Failure :(');
            });
        }
        else
        {
            // Deliver an OpenID form on all other URLs
            res.writeHead(200);
            res.end('<!DOCTYPE html><html><body>'
                + '<form method="get" action="/authenticate">'
                + '<p>Login using OpenID</p>'
                + '<input name="openid_identifier" />'
                + '<input type="submit" value="Login" />'
                + '</form></body></html>');
        }
    });
server.listen(80);
```

A more elaborate example including extensions can be found in `sample.js` in the GitHub repository.

## Supported Extensions
This library comes with built-in support for the following OpenID extensions:

 - The Simple Registration (SREG) 1.1 extension is implemented as `openid.SimpleRegistration`.
 - The Attribute Exchange (AX) 1.0 extension is implemented as `openid.AttributeExchange`.
 - The OAuth 1.0 extension is implemented as `openid.OAuthHybrid`.
 - The User Interface 1.0 extension is implemented as `openid.UserInterface`.
 - The Provider Authentication Policy Extension 1.0 (PAPE) is implemented as `openid.pape`.

## Storing association state

To provide a way to save/load association state, you need to mix-in two functions in
the `openid` module:

 - `saveAssociation(provider, type, handle, secret, expiry_time_in_seconds, callback)` is called when a new association is established during authentication. The callback should be called with any error as its first argument (or `null` if no error occured).
 - `loadAssociation(handle, callback)` is used to retrieve the association identified by `handle` when verification happens. The callback should be called with any error as its first argument (and `null` as the second argument), or an object with the keys `provider`, `type`, `secret` if the association was loaded successfully.

The `openid` module includes default implementations for these functions using a simple object to store the associations in-memory.

If you replace these, you can also replace `removeAssociation(handle)`, which is called to remove an association and returns `true` when it succeeds. The default `saveAssociation` removes the association when it expires; your own implementation needs to handle expiry itself, using `expiry_time_in_seconds`.

## Storing nonces

Each OpenID 2.0 assertion carries a nonce, which is saved when the assertion is verified so that the same assertion cannot be used a second time. To store nonces somewhere else than in-memory, mix-in this function in the `openid` module:

 - `saveNonce(nonce, expiry_time_in_seconds, callback)` is called once an assertion has passed all other checks. If the nonce has not been saved before, save it and call `callback(null, true)`. If it has been saved before, the assertion is replayed: call `callback(null, false)`. If saving fails, call `callback(error)`; the assertion is then rejected. The nonce can be forgotten after `expiry_time_in_seconds`. Checking and saving should be one atomic operation in your store.

## Running more than one process

The default stores keep their state in the memory of one process. If your application runs as several processes or instances, replace them with stores that all instances share: otherwise an association made by one instance is unknown to the others, and an assertion that one instance has verified can be replayed against another.

## Caching discovered information

The verification of a positive assertion (i.e. an authenticated user) can be sped up significantly by avoiding the need for additional provider discoveries when possible. In order to achieve, this speed-up, node-openid needs to cache its discovered providers. You can mix-in two functions to override the default cache, which is an in-memory cache utilizing a simple object store:
  
  - `saveDiscoveredInformation(key, provider, callback)` is used when saving a discovered provider.  The following behavior is required:
    - The `key` parameter should be used as a key for storing the provider - it will be used as the lookup key when loading the provider. (The key is the claimed identifier.)
    - When saving fails for some reason, `callback(error)` is called with `error` being an error object specifying what failed.
    - When saving succeeds, `callback(null)` is called.

  - `loadDiscoveredInformation(key, callback)` is used to load any previously discovered information about the provider for an identifier. The following behavior is required:    
      - When no provider is found for the identifier, `callback(null, null)` is called (i.e. it is not an error to not have any data to return).
      - When loading fails for some reason, `callback(error, null)` is called with `error` being an error string specifying why loading failed.
      - When loading succeeds, `callback(null, provider)` is called with the exact provider object that was previously stored using `saveDiscoveredInformation`.

The default cache keeps at most 1000 providers, each for at most an hour. A provider that is no longer in the cache is discovered again when an assertion for its identifier is verified.

## OpenID 1.x and the return URL

An OpenID 1.0/1.1 response says neither which claimed identifier it is for, nor does it have a nonce. When authenticating with an OpenID 1.x provider, the library therefore adds two query parameters of its own to the return URL, `openid1_claimed_id` and `openid1_nonce`, which the provider signs along with the rest of the return URL. They come back in the request to your verification URL and need no handling on your part. A login with an OpenID 1.x provider must be completed within an hour.

## Proxy Support
`node-openid` makes HTTP and HTTPS requests during authentication. You can have these
requests go through a proxy server, by using the following environment variables:

 - HTTP_PROXY_HOST and HTTP_PROXY_PORT control how http:// requests are sent
 - HTTPS_PROXY_HOST and HTTPS_PROXY_PORT control how https:// requests are sent

## License

OpenID for Node.js is licensed under the MIT license. See LICENSE for further details.