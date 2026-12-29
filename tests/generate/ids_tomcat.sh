set -e
mkdir -p /lib
cp /gen/fetch.java /tmp/fetch.java
java /tmp/fetch.java https://repo1.maven.org/maven2/org/apache/tomcat/embed/tomcat-embed-core/10.1.34/tomcat-embed-core-10.1.34.jar /lib/tomcat.jar
cp /gen/ids_tomcat.java /tmp/ids_tomcat.java && cd /tmp && java -cp /lib/tomcat.jar ids_tomcat.java /out
