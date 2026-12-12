import Foundation
final class Probe: NSObject, NSXPCListenerDelegate, FilterChannel {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: FilterChannel.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }
    func exchange(_ data: Data, reply: @escaping (Data) -> Void) { reply(data) }
}
let p = Probe()
let listener = NSXPCListener.anonymous()
listener.delegate = p
listener.resume()
let client = NSXPCConnection(listenerEndpoint: listener.endpoint)
client.remoteObjectInterface = NSXPCInterface(with: FilterChannel.self)
client.resume()
let api = client.remoteObjectProxyWithErrorHandler { print($0); exit(2) } as! FilterChannel
let data = try JSONEncoder().encode(Request(policy:Policy(), decisions:[:],refresh:true))
api.exchange(data) { result in print("XPC:",result == data); exit(result == data ? 0 : 1) }
DispatchQueue.global().asyncAfter(deadline:.now()+3) {exit(3)}
dispatchMain()
