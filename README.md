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
 - The Provider Authentication Policy Extension 1.0 (PAPE) is implemented as `openid.PAPE`.

## Storing association state

To provide a way to save/load association state, you need to mix-in two functions in
the `openid` module:

 - `saveAssociation(provider, type, handle, secret, expiry_time_in_seconds, callback)` is called when a new association is established during authentication. The callback should be called with any error as its first argument (or `null` if no error occured).
 - `loadAssociation(handle, callback, provider)` is used to retrieve the association identified by `handle`. It is called when verification happens, and also during authentication, to check that a handle from a provider is not already in use for another provider. Providers choose their own handles, so two providers can use the same one. `provider` is the provider that the association must be with: a store that keeps associations by `handle` and `provider.endpoint` together, as the default store does, lets no provider block the handles of another. A store that goes by `handle` alone can ignore the argument; an association with another provider is then refused. Call `callback(null, association)` with an object with the keys `provider`, `type`, `secret` if there is an association with the handle, `callback(null, null)` if there is none, and `callback(error)` if loading failed.

The `openid` module includes default implementations for these functions, which keep the 10,000 most recent associations in memory, each for at most 30 days. Each login makes an association, so a flood of logins can push out the associations of logins that are under way; limit the rate of requests to the URL that starts authentication, or use a store of your own.

If you replace these, you can also replace `removeAssociation(handle, provider)`, which is called to remove an association and returns `true` when it succeeds. The default store forgets an association when it expires; your own implementation needs to handle expiry itself, using `expiry_time_in_seconds`. The association must be stored with its `provider`: verification refuses an association that was not made with the provider that is discovered for the identifier.

## Storing nonces

Each assertion carries a nonce, which is saved when the assertion is verified so that the same assertion cannot be used a second time. For OpenID 2.0 the nonce is the provider's; for OpenID 1.x it is one that the library adds to the return URL. To store nonces somewhere else than in-memory, mix-in this function in the `openid` module:

 - `saveNonce(nonce, expiry_time_in_seconds, callback, endpoint)` is called once an assertion has passed all other checks. The `nonce` argument is a key made from the nonce and where it came from; store it as it is. If the nonce has not been saved before, save it and call `callback(null, true)`. If it has been saved before, the assertion is replayed: call `callback(null, false)`. If saving fails, call `callback(error)`; the assertion is then rejected. The nonce can be forgotten after `expiry_time_in_seconds`. Checking and saving should be one atomic operation in your store. `endpoint` is the endpoint of the provider that the assertion is from.

The default nonce store keeps at most 120,000 nonces in memory and rejects assertions when it has no room, with the error `Nonce could not be saved`. A nonce is kept for 5 to 10 minutes with OpenID 2.0, and for up to 65 minutes with OpenID 1.x. Whoever runs a provider can make it sign any number of assertions, each with a new nonce, and so can a user of a provider who signs in over and over. To keep one of them from using up all the room, the last 20,000 places are only for providers with fewer than 2,000 nonces in the store, where a provider is the host name of its endpoint. While one provider fills the rest of the store, every other provider is limited to 2,000 nonces at a time, which is about 6 logins per second with OpenID 2.0. This does not stop someone who uses many host names: about ten are enough to fill the reserve as well. If that matters to you, or if you have more logins through one provider than the store has room for (about 300 per second with OpenID 2.0, about 25 per second with OpenID 1.x), use a store of your own, limit each provider in it as you see fit, and limit the rate of requests to the URL that verifies assertions.

## Running more than one process

The default stores keep their state in the memory of one process. If your application runs as several processes or instances, replace them with stores that all instances share: otherwise an association made by one instance is unknown to the others, and an assertion that one instance has verified can be replayed against another.

## Caching discovered information

The verification of a positive assertion (i.e. an authenticated user) can be sped up significantly by avoiding the need for additional provider discoveries when possible. In order to achieve, this speed-up, node-openid needs to cache its discovered providers. You can mix-in two functions to override the default cache, which is an in-memory cache utilizing a simple object store:
  
  - `saveDiscoveredInformation(key, provider, callback)` is used when saving a discovered provider.  The following behavior is required:
    - The `key` parameter should be used as a key for storing the provider - it will be used as the lookup key when loading the provider. (The key is the claimed identifier, and the provider object has it as `claimedIdentifier`. Verification only uses a stored provider whose `claimedIdentifier` is the key that it was loaded with.)
    - When saving fails for some reason, `callback(error)` is called with `error` being an error object specifying what failed.
    - When saving succeeds, `callback(null)` is called.

  - `loadDiscoveredInformation(key, callback)` is used to load any previously discovered information about the provider for an identifier. The following behavior is required:    
      - When no provider is found for the identifier, `callback(null, null)` is called (i.e. it is not an error to not have any data to return).
      - When loading fails for some reason, `callback(error, null)` is called with `error` being an error string specifying why loading failed.
      - When loading succeeds, `callback(null, provider)` is called with the exact provider object that was previously stored using `saveDiscoveredInformation`.

The default cache keeps at most 1000 providers, each for at most an hour. A store of your own should also forget entries after a while: the provider of an identifier can change. Entries that were stored by version 2.0.23 or earlier are not used. A provider that is no longer in the cache is discovered again when an assertion for its identifier is verified.

## OpenID 1.x and the return URL

An OpenID 1.0/1.1 response says neither which claimed identifier it is for, nor does it have a nonce. When authenticating with an OpenID 1.x provider, the library therefore adds two query parameters of its own to the return URL, `openid1_claimed_id` and `openid1_nonce`, which the provider signs along with the rest of the return URL. They come back in the request to your verification URL and need no handling on your part. A login with an OpenID 1.x provider must be completed within an hour.

## Discovery

The library makes HTTP requests to find the OpenID provider of an identifier, both when authenticating and when verifying. The identifier comes from the user, so these requests go where the user says:

 - The identifier itself is fetched, following up to 5 redirects. The claimed identifier is the URL that it leads to. A document may point to an XRDS document elsewhere, which is fetched too, as is `/.well-known/host-meta` on the host of the identifier if nothing else is found.
 - Only `http://` and `https://` URLs are requested. Each request must finish within 30 seconds and its response may be at most 1 MB.
 - In an HTML page only `<link>` and `<meta>` elements in the head are used.
 - At most 5 providers of an identifier are used.
 - XRI identifiers (`=example`, `@example`) are not supported: the service that resolved them no longer exists.

If your application must not reach certain hosts (such as hosts on an internal network), check the identifier before passing it to the library, and be aware that redirects and discovery documents can name other hosts than the one in the identifier.

## Dependencies

The library has no dependencies. It uses the HTTP client, the URL parser and the cryptography that come with Node.js, and reads discovery documents with a small parser of its own.

## Proxy Support

Requests are made with the HTTP client of Node.js, which uses a proxy server if Node.js is told to: with Node.js 24 or later, set `NODE_USE_ENV_PROXY=1` together with `HTTP_PROXY` and `HTTPS_PROXY`. Earlier versions of this library used an HTTP client that read `HTTP_PROXY` and `HTTPS_PROXY` by itself.

## Upgrading

Versions 2.0.20 to 2.0.24 fixed a number of ways to sign in as someone else, and are stricter than earlier versions about what they accept. What an application may notice:

 - Extension values (Simple Registration, Attribute Exchange and so on) are only reported if the provider signed them.
 - With OpenID 1.x in stateless mode and an identifier that delegates, `claimedIdentifier` in the result is the identifier that was claimed. Up to 2.0.21 it was the delegate.
 - For an identifier that redirects, `claimedIdentifier` is the URL that it redirects to, as the specification requires. Up to 2.0.23 it was the URL before the redirect.
 - For an OpenID 2.0 identifier without a local identifier, the provider must name the claimed identifier as `openid.identity`.
 - OpenID links in the body of an HTML page are no longer used, only those in its head.
 - An OpenID 1.x login that was started with 2.0.23 or earlier cannot be completed with 2.0.24, and the other way around. Upgrade all instances together.
 - Custom stores: discovered information is saved under the claimed identifier only, `loadAssociation` is also called during authentication, and `saveNonce` is also called for OpenID 1.x.
 - Proxy settings: see above.
 - A failure to save a nonce is reported as `Nonce could not be saved`, where it was `Invalid or replayed nonce`. An association that belongs to another provider is reported as `Invalid association handle` by the default store.
 - If you call the default store functions yourself: an association handle must be 1 to 255 printable ASCII characters without spaces to be used in verification, `saveNonce` keeps a nonce for at most two hours, and nonces and handles are compared as text.

## Errors from authentication

When none of the providers of an identifier can be used, the error from `authenticate` has a `providerErrors` list with the `endpoint` of each provider that was tried and a `message` that says why it could not be used. A common reason is a provider that does not support associations, which calls for stateless mode. Text from the provider is not included. The endpoints are given as normalised URLs. The list is meant for logs and for whoever runs the application, not for the user who typed the identifier: the page of an identifier can name any URL as its provider, also one that only your server can reach, and the list says whether that URL answered. The `endpoint` values come from that page, so do not write them to an HTML page as they are.

## License

OpenID for Node.js is licensed under the MIT license. See LICENSE for further details.