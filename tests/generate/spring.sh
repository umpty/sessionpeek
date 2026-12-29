set -e
mkdir -p /m /lib
cp /gen/fetch.java /tmp/fetch.java
java /tmp/fetch.java https://archive.apache.org/dist/maven/maven-3/3.9.9/binaries/apache-maven-3.9.9-bin.tar.gz /m/maven.tar.gz
tar xzf /m/maven.tar.gz -C /m
cat > /m/pom.xml <<'POM'
<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
<groupId>x</groupId><artifactId>x</artifactId><version>1</version>
<dependencies>
<dependency><groupId>org.springframework.security</groupId><artifactId>spring-security-web</artifactId><version>6.5.1</version></dependency>
<dependency><groupId>org.springframework</groupId><artifactId>spring-test</artifactId><version>6.2.8</version></dependency>
<dependency><groupId>jakarta.servlet</groupId><artifactId>jakarta.servlet-api</artifactId><version>6.0.0</version></dependency>
</dependencies></project>
POM
cd /m && /m/apache-maven-3.9.9/bin/mvn -q -B dependency:copy-dependencies -DoutputDirectory=/lib 2>&1 | tail -5
cp /gen/spring.java /tmp/spring.java && cd /tmp && java -cp "/lib/*" spring.java /out
