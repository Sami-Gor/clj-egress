(ns qrsl.ssrf.test-support
  "Small helpers for running com.sun.net.httpserver servers in tests."
  (:import (com.sun.net.httpserver HttpExchange HttpHandler HttpServer)
           (java.net InetSocketAddress)
           (java.nio.charset StandardCharsets)
           (java.util.concurrent ExecutorService Executors)))

(defn send-response
  "Write an HTTP response. HEAD and empty bodies are sent with length -1."
  [^HttpExchange ex status body]
  (let [head? (= "HEAD" (.getRequestMethod ex))
        ^bytes b (if (string? body)
                   (.getBytes ^String body StandardCharsets/UTF_8)
                   body)]
    (if (or head? (zero? (alength b)))
      (do (.sendResponseHeaders ex (int status) -1)
          (.close ex))
      (do (.sendResponseHeaders ex (int status) (alength b))
          (with-open [os (.getResponseBody ex)]
            (.write os b))))))

(defn send-redirect [^HttpExchange ex status location]
  (.set (.getResponseHeaders ex) "Location" location)
  (send-response ex status ""))

(defn header-value [^HttpExchange ex header-name]
  (some-> (.getRequestHeaders ex) (.getFirst header-name)))

(defn path [^HttpExchange ex]
  (.getPath (.getRequestURI ex)))

(defn start-server
  "Start an HttpServer on `host` with a random port. Returns
  {:server srv :executor ex :host host :port port}. Throws if bind fails."
  ([handler] (start-server "127.0.0.1" handler))
  ([host handler]
   (let [srv (HttpServer/create (InetSocketAddress. ^String host 0) 0)
         executor (Executors/newVirtualThreadPerTaskExecutor)]
     (.setExecutor srv executor)
     (.createContext srv "/"
                     (reify HttpHandler
                       (handle [_ ex]
                         (try
                           (handler ex)
                           ;; Expected when the client cancels mid-request
                           ;; (budget tests); never let it kill the handler.
                           (catch Throwable _ nil)))))
     (.start srv)
     {:server srv
      :executor executor
      :host host
      :port (.getPort (.getAddress srv))})))

(defn stop-server [{:keys [server executor]}]
  (when server
    (try (.stop ^HttpServer server 0) (catch Exception _ nil)))
  (when executor
    (try (.shutdownNow ^ExecutorService executor) (catch Exception _ nil)))
  true)
