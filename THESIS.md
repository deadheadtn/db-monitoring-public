# Threat and Behavior Analysis on Databases

Nejmeddine Khechine

April 2020

## Supervisors&#39; signatures

Academic supervisor

|
 |
| --- |

Corporate internship supervisor

|
 |
| --- |

## Acknowledgement

## Abstract

Information security is an important aspect of business continuity for every IT based company. It provides continuous monitoring and incident handling on threats and anomalies in the IT infrastructure ( Hypervisors, Network equipment, Databases, Workstations and Terminals).

Databases are a sensitive,difficult and costly layer to protect. with the availability of multiple DBMS and architectures the task is more challenging than ever before.

Database activity monitoring solutions that exist in the market are very expensive to acquire and maintain. However they are very well needed but not every company can have them.

**Keywords:** DBMS, DAM,IT

##


## Résumé

La sécurité de l&#39;information est un volet très important pour toute entreprise base sur la technologie. Les bases de données est une couche très sensible du maillons, car ils demandent une importante quantité de supervision. Avec la disponibilité de plusieurs système de gestion de base de données, être capable d&#39;assurer et maîtriser leurs securite n&#39;est pas une chose facile.

Plusieurs solution de protection de base de données sont disponible sur le marché, mais il n&#39;est pas à la porte de toute les sociétés dû a leurs prix exorbitant

## Contents

**[Supervisors&#39; signatures](#_8byl8eyb6eo3) 1**

**[Acknowledgement](#_tlwnvozbaots) 2**

**[Abstract](#_74sk6875cry2) 3**

**[Résumé](#_oezg5hbye3wg) 4**

**[Contents](#_nnmx0u4z0vmz) 5**

**[List of images](#_6rb19shj9abq) 8**

**[List of tables](#_lm5jgptckpsc) 9**

**[List of abbreviations and acronyms](#_nlqmvp7xblbj) 9**

**[General Introduction](#_w2on6qt5oc2k) 10**

**[Chapter 1: Project identification](#_tmryxpio36g0) 11**

[Introduction](#_3pjg3cb9mn07) 11

[About Alfaros](#_njuntnjkinas) 11

[Project scope](#_7t6wrkflxwr) 11

[Issues](#_sdy00fherfze) 11

[Objectives](#_9vnajok71xpq) 12

[Methodology](#_7a4vlyfeu5tk) 12

[Definition](#_49mb9tdns19t) 12

[Agile Methodology](#_186xa71zzk2v) 12

[Waterfall development process](#_tvoyz0i4f1f8) 13

[Gantt chart](#_x75abemmkwvs) 15

[Study of the used solution in Alfaros](#_yjels9scuxfk) 16

**[Conclusion](#_s63kly8rxnd1) 16**

**[Chapter 2: State of the art](#_kbkpss3y93is) 17**

[Introduction:](#_izqomr9c12z4) 17

[Operating Systems:](#_86ur1gi8gr1o) 17

[Definition](#_bco4lv21sso2) 17

[Database Management Software:](#_4chx742u05jp) 18

[Definitions](#_slibxyo2y3bj) 18

[Used DBMS](#_2cen4z3nq203) 19

[DAM](#_twndn5d87sgq) 19

[Definition](#_beoot9dir4mg) 19

[Types of DAM architectures](#_13v3gfge8tbg) 20

[Network based interception](#_ndh3ienj9kvy) 21

[Kernel-based interception](#_1dh7ddebtjc3) 21

[Log-based interception](#_1r7qkzuhfk5e) 22

[Conclusion](#_7izpg0dq174p) 23

[Available solutions](#_mhgtop8assvd) 24

[IBM Guardium](#_pw3eam4qrlji) 24

[Oracle Database Vault](#_8m9rsus1unov) 25

[Imperva](#_yk97jrglqodo) 26

[Conclusion](#_f6zg0okg7isi) 27

[Why Strace ?](#_dab54asqvcfc) 27

[Definition](#_bvig38dy4ebq) 27

[Benefits of Strace](#_348fnxc0uccf) 27

[Elasticsearch](#_qr7o3gmbvyo5) 28

[Definition](#_5ehe3pov6re) 28

[Benefits of using Elasticsearch](#_j4vquvnhbz7e) 29

[Flask](#_1kre234y643o) 29

[Introduction](#_aiqlqc8s0ufx) 29

[Conclusion:](#_7vuwdpqubb2m) 30

**[Chapter 3: Requirement analysis and design](#_iwr92vromiyf) 31**

[Introduction:](#_fzemxr49vljv) 31

[Requirement analysis](#_8a0q5h31mjt) 31

[Functional analysis](#_tfye46ka6dka) 31

[Non-functional analysis](#_7yd396ubxhwx) 31

[System Sequence diagram](#_pdo4l5bx6dmh) 32

[Static design](#_9smk8vvuy4xi) 33

[Use case Diagram](#_zgbrl8nnnqqr) 34

[Conclusion:](#_jrtbtf41pkmy) 35

**[Chapter 4: Implementation](#_vz80u8dvnicu) 36**

[Introduction:](#_dolnhwf43hsx) 36

[Intercepting data using system calls with Strace and Audit trail](#_61vlsw1qu9di) 36

[Definition](#_icpx6zk3u24k) 36

[Strace Parameters example](#_8dseiw7silo7) 36

[Strace on Mysql server](#_pyli9nizqs8) 37

[Strace on MongoDB](#_wxtmxyij7bqk) 37

[Audit trail for Oracle](#_630h53zghrct) 39

[Definition](#_87uqtxkeo1i) 39

[Configuration](#_55zgkvrzmsku) 40

[Intercepting data](#_luxibvo7h9e3) 40

[Data transfer](#_4jf5evm947zo) 41

[Elasticsearch client](#_yf3g2ce0dh6k) 41

[SSL and authentication](#_fyb5uut4yrl3) 41

[Data commit to server](#_itropq7wubfu) 42

[Elasticsearch](#_5imfodfgz34u) 42

[Anomaly detection using regular expressions](#_l5h9hfumu8cr) 45

[Introduction](#_z5fjl3kxpd4p) 45

[Regex for typical SQL Injection attack](#_nuwu6ekhr3mo) 45

[Neural network and Feature extraction](#_nwmz78i8smf2) 46

[Definition](#_bx84tkcsyal3) 46

[Feature extraction using sklearn](#_uzhn84c5i1we) 46

[Keras](#_os489fcb4ctm) 48

[Dataset preparation](#_23suebt12wk2) 48

[Model accuracy](#_zahldv7qiyfj) 49

[Comparing Regular expression and Neural network techniques](#_lc8ovjo35jx8) 50

[Empirical comparison](#_7s8a9tkqwawo) 50

[Dashboard development phase](#_6yzj3as6f8hs) 51

[Integrated development environment (IDE)](#_hkno2b3pty8x) 51

[Definition](#_eiem6gpzg03z) 51

[Cloud9](#_y48a0g4ftf0e) 51

[Sign-in and sign-up](#_n7omlwm7gs47) 52

[User agreement and Security implications](#_i4tbw7pfm40q) 54

[Security risks](#_btzd0q1y5g1y) 54

**[References](#_du4mh66jnpwm) 55**

**[Figures](#_opej3b4ysxbr) 55**

##


|
## List of images


- [Figure 1. Host company&#39;s Logo (ALFAROS)](#qtsthrrch2d5)
- [Figure 2. Waterfall DP](#xc6as1uwz2kq)
- [Figure 3. Gantt Diagram](#1r5te4a3newz)
- [Figure 4. IBM Guardium data protection Dashboard](#1tcggwq0kckr)
- [Figure 5. Global servers market share by OS](#mlk5r8t0vwbh)
- [Figure 6. Most popular databases in 2017](#fpt5xqgjbcql)
- [Figure 7. Database activity monitoring schema](#fly4ac3qrar7)
- [Figure 8. Network-based interception architecture](#elnpx0rodps4)
- [Figure 9. Guardium kernel based interception system.](#dhwecvusoijz)
- [Figure 10. Basic log collection method](#azbt99uyp7xp)
- [Figure 11. Top DAM vendors and features.](#sgwkkcp3zpic)
- [Figure 12. IBM Guardium Logo](#irriusj198st)
- [Figure 13. Oracle Database Vault Logo](#v6uct5l1dv3d)
- [Figure 14. The imperva logo](#s0cnlln82fns)
- [Figure 15. Elasticsearch Logo](#xm50uo87mgr8)
- [Figure 16. Elasticsearch inbound and outbound query interaction](#umdin5tgk6qs)
- [Figure 17. Flask logo](#pdrjfla1kzk1)
- [Figure 18. Launching Sniffing agent](#280zoqju19qh)
- [Figure 19. Component diagram](#e56alv6mvi73)
- [Figure 20. use case diagram](#8qgnq9n15jpa)
- [Figure 21. HTTP compared to HTTP over SSL](#tqdquielomrn)
- [Figure 22. basic schema layers of a neural network](#we12qqk35ine)
- [Figure 23. variables sensitivity against the classification process](#jxuy4932epp4)
- [Figure 24. Feature extraction process](#83lhef7hdys)
- [Figure 25. Before vectorization](#kvpsl4be2t1h)
- [Figure 26. Dataset after applying the vectorization function](#fub9u69l7jy5)
- [Figure 27. Model training](#g77fpoyh9d1b)
- [Figure 28. The final accuracy reached at the end of the 10 epochs is 98.45%.](#8afepvxtustj)
- [Figure 29. Cloud9 logo](#mq8fov9y6ww2)
- [Figure 30. sign-up page](#vvuds11pf4bt)
- [Figure 31. Download page for the sniffing agent](#aym1cl22ntp)
- [Figure 32. Home page (insights)](#ce1wkxtag386)
- [Figure 33. DBMS list selection.](#g216zfamzria)
 |
| --- |

|
## List of tables


- [Table 4. Intercepted data on MySQL 5.5 and older](#3rui5scj82fe)
- [Table 5. Intercepted data on MySQL newer than 5.5](#1nve4n29r4z)
- [Table 6. Intercepted audit trail on Oracle Express](#44xrmkpwb00d)
- [Table 7. Intercepted queries on MongoDB](#ao0ity4w0qzm)
- [Table 8. Intercepted alerts on MongoDB](#mqd4qtvzyv5a)
- [Table 9. Comparing Regular expression and Neural network](#3gm0rhivn4n1)
 |
| --- |

## List of abbreviations and acronyms

**DBMS** Database Management System

**DAM** Database Activity Monitoring

**Regex** Regular expression

**SaaS** Software as a Service

**OS** Operating System

**NoSQL** Not only SQL

**SQL** Structured Query Language

**JSON** JavaScript Object Notation

**WSGI** Web Server Gateway Interface

**SYSCALL** system call

**IDE** Integrated Development environment

**REST** Representational State Transfer

**API** Application Programming Interface

## General Introduction

Database security is more than just important: it is essential to any company with any online component. Sufficient database security prevents data loss or compromission, which may have serious ramifications for the company both in terms of finances and reputation. Data breaches have seen a record high in the year 2019 with a 54% increase compared to 2018, Over 3,800 publicly disclosed attacks and 4.1 billion records leaked. [1]

Tackling security issues has never been this challenging and it is only going to increase with the democratization of Internet. For this matter the number of security related startups has been exponentially growing for the past decade targeting cutting edge issues in order to significantly reduce privacy and financial risks.

Database security helps:

- Company&#39;s block attacks, including ransomware and breached firewalls, which in turn keeps sensitive information safe.
- Prevent malware or viral infections which can corrupt data, bring down a network, and spread to all end point devices.
- Ensure that physical damage to the server doesn&#39;t result in the loss of data.
- Prevent data loss through corruption of files or programming errors.

## Chapter 1: Project identification

## Introduction

In the first chapter i will provide an introduction to the host company&#39;s services and goals. Then I will detail the scope of the project,the issues encountered during the development, the objectives reached and finally i will explain the methodology used to accomplish this project.

  1.
## About Alfaros

![](RackMultipart20200429-4-1ylqyc8_html_35eb7e6454ae3b83.png)

_Figure 1. Host company&#39;s Logo (ALFAROS)_

Alfaros is a Tunisian based company focused on security solution integration. Founded by Atef Khechine in 2016. Alfaros is a joint venture between a team with a large experience in Telecom and a Luxembourg company (Excellium‐Services) leader in Managed security Services.

The offices are based in Ghazella Technopark.

Alfaros has been focusing it&#39;s work in the African continent by providing security solutions for several african government agencies (Guinea, Ivory coast, Cameroun).

  1.
## Project scope

This project was made within Alfaros to provide a lightweight solution to Monitor DBMS&#39;s activities for small and medium sized companies that can&#39;t afford to deploy an expensive DAM (Database activity monitoring).

    1.
### Issues

Due to high number of used DBMS and Operating systems in the word, creating a cross platform query sniffer compatible with several databases is not an easy task to perform. In fact system architecture, kernel event handling and database runtime environment surface is huge to cover.

    1.
### Objectives

The objectives of this project is to design, build and deploy a fully fledged database activity monitoring solution.

- Building a sniffing agent which will intercept, parse, collect and save database queries of Mysql, MongoDB and Oracle express.
- Design, Build and deploy a SaaS platform which will serve as a monitoring dashboard for clients.
- Develop a machine learning algorithm to detect and classify queries in a supervised or unsupervised type of model.

  1.
## Methodology

    1.
#### Definition

According to oxford dictionary a methodology is &quot;​a set of methods and principles used to perform a particular activity&quot; [2]

    1.
#### Agile Methodology

Agile is the ability to create and respond to change. It is a way of dealing with, and ultimately succeeding in an uncertain and turbulent environment.

The authors of the Agile Manifesto chose &quot;Agile&quot; as the label for this whole idea because that word represented the adaptiveness and response to change which was so important to their approach.

Agile software development is an umbrella term for a set of frameworks and practices based on the values and principles expressed in the Manifesto for Agile Software Development and the 12 Principles behind it. When you approach software development in a particular manner, it&#39;s generally good to live by these values and principles and use them to help figure out the right things to do given your particular context [3].

    1.
#### Waterfall development process

The waterfall process aims to divide the project into smaller chunks and tackle them on after the other. Just as shown in the figure below.

![](RackMultipart20200429-4-1ylqyc8_html_b58147ef04151946.png)

_Figure 2. Waterfall DP_

- Requirements: The first phase involves getting familiar with the design and what is its function, purpose, compliance to respect, ect.
- System Design: The requirement specifications from the first phase is designed and prepared in this phase. System Design helps in identifying hardware, system requirements and system architecture.
- Implementation: With inputs from system design, the system is first divided in small programs called units, which are introduced into the next phase. Each unit is developed and tested for its functionality which is referred to as Unit Testing.
- Integration and Testing: All the units developed in the implementation phase are integrated into a system after testing of each unit. The software is going into a rigorous testing phase to find, report and fix any bug or anomaly in the code. This is done so that the client will not face any problem when using the product.
- Deployment of System: Once all the functional and nonfunctional requirement are successfully implemented and running. The software will be deployed in the client&#39;s environment or put in the market to be sold.
- Maintenance: The client is provided with regular maintenance and support for the developed software, because most problems occur when deployed in real life scenarios.

**Advantages of the Waterfall Model**

- The advantage of waterfall development is that it allows for departmentalization and control. Focusing on a single phases instead of working on multiple phases simultaneously.
- The waterfall model progresses through easily understandable and explainable phases and therefor it&#39;s easier to work on.
- It is easy to manage due to the rigidity of the model, each phase has specific deliverables and a review process.
- Non overlapping of phases. Most efficient on small projects where requirements are well divided..

**Disadvantages of Waterfall Model**

- Difficulty to estimate financial outcome for each phase of the development process.
- Non-flexibility of the model to go back 2 or 3 steps back, it is very difficult to go from the implementation phase back to the requirement.
- Not a good model for complex and object-oriented projects.
- Not suitable for very probable changing projects.

  1.
## Gantt chart

The Diagram below shows the tasks accomplished from the 1st of november to the 30th of march.

![](RackMultipart20200429-4-1ylqyc8_html_74c83c4feed420eb.png)

_Figure 3. Gantt Diagram_

Identifying the key tools and software that are going to be needed for the better accomplishment of the project was done in a group brainstorming in the company&#39;s office, Which led to the classification of different existing tools.

I immediately started working on the technical aspect as soon as the requirement have been laid down on the 7th of november. Incremental iteration have been successful by intercepting the appropriate data for different databases until the 1st week of december.

Preparing, cleaning and parsing data to Elasticsearch servers.

  1.
## Study of the used solution in Alfaros

The existing solution used by Alfaros to monitor database activities is the well know IBM Guardium. This DAM has proven to be the leader for years crushing any competition by the advances and ease of use of the technology.

![](RackMultipart20200429-4-1ylqyc8_html_7882214b891c7b3.png)

_Figure 4. IBM Guardium data protection Dashboard_

Guardium is mostly used in the banking and the financial industry because of the sensitivity of data. The price tag for acquiring the solution is estimated around 50,000 USD for protecting 3 databases including fees. The high price of the solution makes it very well out of reach for a huge market share of businesses that need such solution but can&#39;t acquire it. Of course there are other actors which have similar product but the price tag will still be out of reach.

## Conclusion

The project was held at Alfaros in Ghazella technopark, Ariana. Tunisian startup partnered with a luxembourg company Excellium solution, focusing on providing security solution on the African continent. In this chapter the scope, objectives were detailed as well as the issues encountered. The Methodology used to accomplish this project which is Agile using a hybrid process between waterfall development and Scrum. The technologies used in the project will be further detailed in the next chapter.

## Chapter 2: State of the art

## Introduction:

This chapter will cover the technical part of the project. The first part will provide a better insight on the environment of the project, Operating systems and Database management softwares involved, what a Database Activity Monitoring is and finally Strace (the tool used to intercept queries).

  1.
## Operating Systems:

    1.
### Definition

An operating system is a system software that provide a bridge between the hardware and the user. Allowing developers to build programs on a higher level than binary programming in the most human understandable way possible. For hardware functions the operating system handles memory allocations, process management and Input/Output for softwares or directly to users.

Most important features:

- Memory Management
- Processor Management
- Device Management
- File Management
- Security
- Control over system performance
- Job accounting
- Error detecting aids
- Coordination between other software and users

Some popular Operating Systems include Linux Operating System, Windows Operating System, VMS, OS/400, AIX, z/OS, etc.

![](RackMultipart20200429-4-1ylqyc8_html_5c40d53cff1b992b.png)

_Figure 5. Global servers market share by OS_

The huge market share of linux operating system in terms of production servers provide a good decision making choice of the OS to choose.

Future iterations of the Sniffing agent will be compatible with Windows too since the growing market of windows run DBMS is also booming for the last 5 years.

  1.
## Database Management Software:

    1.
### Definitions

A **database** is a collection of related data which represents some aspect of the real world. A database system is designed to be built and populated with data for a certain task.

**Database Management System (DBMS)** is a software for storing and retrieving users&#39; data while considering appropriate security measures. It consists of a group of programs which manipulate the database. The DBMS accepts the request for data from an application and instructs the operating system to provide the specific data. In large systems, a DBMS helps users and other third-party software to store and retrieve data.

DBMS allows users to create their own databases as per their requirement. The term &quot;DBMS&quot; includes the user of the database and other application programs. It provides an interface between the data and the software application.[4]

    1.
### Used DBMS

![](RackMultipart20200429-4-1ylqyc8_html_392608da6e945133.png)

_Figure 6. Most popular databases in 2017_

For this project I chose to work on MySQL, MongoDB and Oracle.

The choice was made for MySQL since it is the dominant DBMS in the SQL market, I chose MongoDB because it is the only NoSQL DBMS and Oracle for its advanced features and corporate use. Future iterations of the sniffing agent will be compatible will most DBMS.

  1.
## DAM

    1.
### Definition

Database activity monitoring (DAM) is the process of observing, identifying and reporting a database&#39;s activities. Database activity monitoring tools use real-time security technology to monitor and analyze configured activities independently and without relying on the DBMS auditing or logs.

These tools also help in detecting unusual and unauthorized, internal or external activities while still gauging the effectiveness of security tools and policies in place. In so doing, system administrators are able to improve the prevention and protection of sensitive data from intruders.

Features:

- Monitor and audit all database activity independently including SELECT transactions and privileged users&#39; activities, without performance degradation
- Securely store the database activity outside the monitored database
- Generate alerts whenever policy violations are detected
- Aggregate and correlate database activities from multiple heterogeneous database management systems
- Enforce separation of duties of database administrators, monitor the administrator&#39;s activities and prevent the manipulation or tampering of recorded activities or logs [5]

![](RackMultipart20200429-4-1ylqyc8_html_64be42def436e92c.png)

_Figure 7. Database activity monitoring schema_

    1.
### Types of DAM architectures

The primary goal of a DAM is to track or intercept queries that are being executed in the database.

Without this condition being fulfilled the monitoring is useless.

Multiple techniques and methods are being used to fulfil this task.

      1.
#### Network based interception

The network-based architecture works in a very similar way as a standard firewall that receives all the of packets, but instead of traffic from all services. It receives packets from the DBMS server.

![](RackMultipart20200429-4-1ylqyc8_html_bf040d90fa8a4dd6.png)

_Figure 8. Network-based interception architecture_

As you can see in the figure above, the inbound traffic moves from the clients network (A) to the management Network ( C ), and to the Database network (B). and vise versa for outbound traffic. This solution is very limiting in terms of implementation since there is network equipment that needs to be installed and configured either physically or virtually. Also it is a solution that is very specific to vendors such as Oracle or Microsoft SQL and will not be working on multiple softwares. This restrictions is mostly due to encryption purposes thus intercepting encrypted traffic is useless.

      1.
#### Kernel-based interception

A Kernel-based interception architecture is use by most of the vendors because it provides multiple advantages over Network-based method:

- The time it takes to pack a query into a packet and send it over a network will time much more time then intercepting the query in the DBMS process directly.
- The ability to stop certain queries and modify them with a very little overhead.
- No physical or virtual hardware installation.
- Easily configurable and updatable

![](RackMultipart20200429-4-1ylqyc8_html_36cfb1dcb82edf0f.png)

_Figure 9. Guardium kernel based interception system._

In this figure S-TAP is the sniffing engine of Guardium. So when a client send a query to the database the S-TAP intercepts the query and sends it to Guardium appliance for verification and compliance approval. This method is done by tapping into the Kernel and process system calls and shared memory buffers.

      1.
#### Log-based interception

The final method commonly used of query sniffing is the log-based which is the least used. This methods provides the least level of control over the data collected. Since every vendor uses a specific data formatting for logs, generalizing data collector will be asymmetric and unbalanced.

One of the best log-based formatting is done by the giant Oracle with the oracle express software. Providing a variety of highly configurable and scalable auditing log.

![](RackMultipart20200429-4-1ylqyc8_html_42980c675e8fa585.png)

_Figure 10. Basic log collection method_

      1.
#### Conclusion

All three of the architectures have their flaws and advantages but the one that stands out the most in terms of scalability, resource consumption, integration and deployment is the kernel-based interception. Multiple tools and libraries are available to design and develop such software like Strace, Dtrace and System-tap to name a few. These tools are part of the debugging and tracing family. More will be details in 2.4 phase.

    1.
### Available solutions

![](RackMultipart20200429-4-1ylqyc8_html_b54237817dac2ef7.png)

_Figure 11. Top DAM vendors and features._

This figure shows the major players in the database security industry. With IBM as a leader with &quot;Guardium data security&quot;

In this phase I will explain what are the advantages, technologies and cost for each of the best 3 solutions of DAM.

      1.
#### IBM Guardium

![](RackMultipart20200429-4-1ylqyc8_html_2267d9ca577195a1.png)

_Figure 12. IBM Guardium Logo_

- **Vulnerability assessment** :Discovering known and complex vulnerabilities in databases.
- **Data discovery and classification** : Listening on all the queries and make sense of data in transit by clustering and classifying data.
- **Data protection** : All data in transit is strongly encrypted.
- **Monitoring and analytics** : Complete role access and performance monitoring for both users and system interactions using anomaly detection and security information and event management (SIEM) integration can be provided.
- **Threat prevention** : This refers to methods of protection from cyber attacks such as distributed denial-of-service (DDoS) or SQL injection, mitigation of unpatched vulnerabilities and other database-specific security measures.
- **Access management** : Monitoring every aspect of of access management, by assessing users and attributing a score to their respect to user privileges.
- **Audit and compliance** : Centralizing, auditing and reporting across multiple database environments.
- **Performance and scalability** : It is a crucial requirement for all database security solutions to be able to withstand high loads, minimize performance overhead and support deployments in high-availability configurations.

From an IT business standpoint all these features are very important and necessary. IBM made sure to master them and therefore attract customers

      1.
#### Oracle Database Vault

![](RackMultipart20200429-4-1ylqyc8_html_69a417ba75637bc7.png)

_Figure 13. Oracle Database Vault Logo_

- **Protect sensitive data** : Applying strong internal control over data privacy. Compliant with GDPR ( EU General Data Protection Regulation) and most credit card and banking compliance laws.
- **Data protection** : Detecting any unauthorized changes in databases. With critical commands such as (drop, grant or alter)
- **Multiple factor authorization** : Blocking attacker when using sensitive account credentials to login without proper authorization. The use of ip, username, client program version to determine the authenticity of the user.
- **Interaction speed** : Database Vault has proven to be a fast and reliable tool reducing overhead time to minimum.
- **User role management** : Every user have a specific role with specific privileges any action not allowed will be automatically triggered and logged.

The downside of Oracle database vault is that it only applies to oracle express, Other database vendors are not compatible and therefor not supported. Since Oracle has proven to be a good contender in the database management industry acquiring such tool is very beneficial and reliable. This will mostly cost 2,650 USD a year.

      1.
#### Imperva

![](RackMultipart20200429-4-1ylqyc8_html_ff1ad4f4d974081.png)

_Figure 14. The imperva logo_

Imperva&#39;s solution is called Data protection and database audit(DPDA). Most important features are:

- **Compatibility** : DPDA supports more then 15 DBMS.
- **Deployment and configuration** : Very easy to deploy, integrate and configure with cloud service support and SIEM support across most big vendors.
- **Security policies** : Huge and up to date security policies to immediately protect data and configurable according to the field of business.
- **Activity oversight** : Pinpointing who, when, where, and how all actions are being performed with a clear and concise data.
- **Scalability** : Supporting high traffic data stream without affecting performance. Minimizing the impact on the server&#39;s load for a fully uninterrupted operation.

      1.
#### Conclusion

Across all these database activity monitoring solutions the common variable between them is the astronomical price tag. Providing a competitive price for the DAM market is a very challenging task especially when you are competing with billion dollars companies with impressive resources and engineering skills.

  1.
## Why Strace ?

    1.
### Definition

Strace is a diagnostic, debugging and instructional userspace utility for Linux. It is used to monitor and tamper with interactions between processes and the Linux kernel, which include system calls, signal deliveries, and changes of process state. System administrators, diagnosticians and trouble-shooters will find it invaluable for solving problems with programs for which the source is not readily available since they do not need to be recompiled in order to trace them. [6]

    1.
### Benefits of Strace

There is multiple tools similar to strace in terms of functionality but the choice was primarily taken because of:

- Network based interception was off the table since it can be easily mitigated using encryption or the need to install an equipement between the DBMS and the gateway.
- Strace lock into a process and intercepts system calls. ( relying on ptrace )
- Can be run using the bash terminal and available on all linux distributions.
- Highly configurable (what to intercept, size of the contents, file saving and verbosity level)
- Up to date and maintained project

  1.
## Elasticsearch

    1.
### Definition

![](RackMultipart20200429-4-1ylqyc8_html_4d701546c406f1d5.png)

_Figure 15. Elasticsearch Logo_

Elasticsearch is a powerful and highly scalable distributed search engine, it is a document-oriented database, designed to store, retrieve and manage document oriented or semi-structured data. When you use Elasticsearch you store data in JSON document format. Then you query them for retrieval. It is schema-less, using some defaults to index the data unless you provide mapping as per your need. Elasticsearch uses Lucene StandardAnalyzer for indexing, automatic type guessing, and more precision [13].

![](RackMultipart20200429-4-1ylqyc8_html_cfd46ab161617be7.png)

_Figure 16. Elasticsearch inbound and outbound query interaction_

    1.
### Benefits of using Elasticsearch

1) Managing huge amount of data: As a comparison to traditional SQL database management systems that take more than 10 seconds to fetch required search query data, Elasticsearch can do that within 10 ms according to marutitech.

2) Direct, easy and fast access: Documents are stored in a close proximity to the corresponding metadata in the index. This reduces the number of data reads and as a result increases the search result response.

3) Scalability of the search Engine: As Elasticsearch has a distributed architecture it enables to scale up to thousands of servers and accommodate petabytes of data. As a result the customers do not need manage the complexity of distributed design as it has been done automatically.

In our case since we are dealing with huge amounts of data being added to the indexes (database), The choice of Elasticsearch is the most convenient since it can have a 1000x times better performance dealing with a considerable amount of data compared to standard database management systems. [7]

  1.
## Flask

    1.
### Introduction

![](RackMultipart20200429-4-1ylqyc8_html_cfbc95cb72c94831.png)

_Figure 17. Flask logo_

Flask is a lightweight Web Server Gateway Interface WSGI web application framework designed to ease the creation of powerful web application while being highly scalable. Flask was built around Werkzeug and Jinja2 and has become one of the most popular Python web application frameworks. A framework is a regroupement of libraries that aims to help developers achieve the required result by making work easier, scalable, efficient and maintainable.

The advantage of using such framework is the fact that Flask comes with little to no dependencies which make it very lightweight and does not force the user to work with multiple libraries. Also Flask was proven to be a robust framework in terms of security, Moreover multiple checks and balances has been integrated into the core in order to provide tools such as :

- Session based authentication
- Role management
- Token based authentication
- Login tracking

All these features are provided out of the box and other features are also available by integrating Flask extension which are not enabled by default such as:

- Flask-login
- Flask-Mail
- Flask-Principal
- Itsdangerous
- Passlib

## Conclusion:

This project required the use of multiple technologies going from system calls with Strace, search engine configuration with Elasticsearch, Web development with Flask. Interacting with all these technologies browden my field of view. Translating the requirement and functionalities will be explained in the next chapter using unified modeling language.

## Chapter 3: Requirement analysis and design

## Introduction:

In the previous chapter we covered the base tools, operating systems and frameworks used. In this chapter I will provide a detail analysis on the design phase with . The project architecture is divided in sub categories that are explained in details in this chapter.

  1.
## Requirement analysis

    1.
#### Functional analysis

Functional requirements details the product&#39;s features, these are the actions that the solution should provide:

- Scan for DBMS process ID and attach to it.
- Intercept, parse and store appropriate data from DBMS.
- Filter normal from malicious queries using REGEX and Neural Network.
- Display meaningful graphs and data to end user.

    1.
#### Non-functional analysis

The solution should also cover both function and non-functional requirements, which can be seen as quality conditions.

- **Lightweight** : The first and most important requirement is the size of the Sniffing agent which will be deployed on client&#39;s servers. The agent should have a significantly low footprints in terms of CPU load and Memory usage.
- **Accurate** : The solution should provide accurate insights to the DBMS&#39;s activities. Minimizing the risk of false positives and false negatives.
- **Realtime** : Reporting real time events on the server is the primary goal to this solution, especially the fact that a database breach can happen in a split second. And providing the tools to counter the attack is crucial.

    1.
#### System Sequence diagram

![](RackMultipart20200429-4-1ylqyc8_html_10a2b858ff0e7eec.png)

_Figure 18. Launching Sniffing agent_

The optimal interaction between the user and the sniffing agent was laid down in the sequence diagram above.

1: The user starts downloading the sniffer on the appropriate server and launching it.

2: The agent will give the hand to the user to choose between different methods of data extraction.

3: The user selected the needed method from 3 choices (sniffing &amp; log , sniffing only , log)

4: The choice is confirmed.

5: The user should select the username created on the dashboard when signing up.

6: When the user is successfully authenticated

7: The sniffer will initiate a scan of available DBMS on the server. And returns the list if successful.

8: Afterwards the user will select one or more DBMS to intercept queries.

9: When the choice is made, the sniffer will start working and initiate the data collection to the Elasticsearch server.

  1.
## Static design

    1. Component Diagram

![](RackMultipart20200429-4-1ylqyc8_html_fcfcb69d74971bea.png)

_Figure 19. Component diagram_

The Diagram above describes the relationship between the Client&#39;s server that hosts the sniffer, the elasticsearch server and the web application server. All the components are using TLS 1.2 asymmetric key exchange to increase security. The sniffing agent and the flask backend interacts with elasticsearch server using REST API which enhances the scalability and reusability of elements in the system.

    1.
#### Use case Diagram

![](RackMultipart20200429-4-1ylqyc8_html_f9d8aa46d05fbca6.png)

_Figure 20. use case diagram_

Since the dashboard is a tool to provide an overview of the activities and insights about the DBMS. its is very important to provide the user good quality data and information to take adequate decision.

The user without a running sniffing agent can only access the download page.

When the sniffing agent is properly running other features can be accessed like:

- Browsing threats
- Browsing queries

Only when the user is successfully logged into the dashboard.

## Conclusion:

This chapter explained the functional as well as the non-functional requirement of the the project. This phase helped mold the final product to be as compliant to the specifications provided as possible.

## Chapter 4: Implementation

## Introduction:

In this chapter there we will deep dive into the parsing process of syscalls from **Strace** to the elasticsearch format, a view of the anomaly detection and finally the monitoring dashboard.

  1.
## Intercepting data using system calls with Strace and Audit trail

    1.
### Definition

A system call is a programmatic way a program requests a service from the kernel, and strace is a powerful tool that allows you to trace the thin layer between user processes and the Linux kernel.

To understand how an operating system works, you first need to understand how system calls work. One of the main functions of an operating system is to provide abstractions to user programs.

An operating system can roughly be divided into two modes [8]:

- Kernel mode: A privileged and powerful mode used by the operating system kernel
- User mode: Where most user applications run

    1.
### Strace Parameters example

Strace is available in all linux distributions, After installation via the package manager or the non-compiled version, Strace should be executed on the linux terminal . The command &quot;Strace&quot; will call for the tool, by adding the parameter -e it will filter through syscalls on a specific process for example **&#39;**** -e read,write ****&#39;** will show only open syscalls.

The -p parameter is for the pid of the process needed for interception.When executing strace -e read,write -p 22443

The output is:

strace: Process 22443 attached

read(0, &quot;x0x0\n&quot;, 65536) = 5

write(1, &quot;x0x0\n&quot;, 5) = 5

This output translates in 2 syscalls intercepted after process attachment with two null bytes being transmitted in HEX format.

    1.
### Strace on Mysql server

Highlighted in blue are the data parsed from strace.

Highlighted in green are the system calls triggered.

For Mysql version below 5.5 uses read system calls. This is an example of a read system call containing an update SQL Query.

- 16821 **1587314439**.180148 read(48, &quot;\3 **UPDATE SPRING\_SESSION SET LAST\_ACCESS\_TIME = 1587314439178, MAX\_INACTIVE\_INTERVAL = 3600, PRINCIPAL\_NAME = null WHERE SESSION\_ID = &#39;96f8b9d0-0a19-465c-8370-c14eb5c4c4c3&#39;**&quot;, 170) = 170 \&lt;0.000021\&gt;

The text above is the output of an update query being executed on the server. The Sniffer will parse the UNIX timestamp, the read syscall containing the query.

For Mysql version above 5.5 uses write and sendto system calls.

- 14927 **1587397239**.002572 write(17, &quot;200420 17:40:39\t 7021 Query\t **SELECT \* FROM users where username=&#39;a&#39;&#39; AND password = &#39;4124bc0a9335c27f086f24ba207a4912&#39;** \n&quot;, 118) = 118 \&lt;0.000025\&gt;
- 14927 **1587397239**.046928 sendto(43, &quot;\276\0\0\1\377(\4#42000 **You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near &#39;4124bc0a9335c27f086f24ba207a4912&#39;&#39; at line 1**&quot;, 194, MSG\_DONTWAIT, NULL, 0) = 194 \&lt;0.000759\&gt;

Highlighted in bold are the data parsed, UNIX timestamp, query and server response.

    1.
### Strace on MongoDB

Highlighted in blue are the data parsed from strace.

Highlighted in green are the system calls triggered.

All MongoDB version behave the same way when interacting with the kernel of the operating system. The executed queries are sent using the write syscall and the result sent to the end user using the sendmsg syscall.

- 19317 **1587832480**.850410 sendmsg(59, {msg\_name=NULL, msg\_namelen=0, msg\_iov=[{iov\_base=&quot;v\0\0\0\367\366\205\0A\0\0\0\335\7\0\0\0\0\0\0\0a\0\0\0\1ok\0\0\0\0\0\0\0\0\0\2errmsg\0\27\0\0\0Authentication failed.\0\20code\0\22\0\0\0\2codeName\0\25\0\0\0 **AuthenticationFailed** \0\0&quot;, iov\_len=118}], msg\_iovlen=1, msg\_controllen=0, msg\_flags=0}, MSG\_NOSIGNAL) = 118
- 8678 **1587324018**.479962 recvmsg(58, {msg\_name=NULL, msg\_namelen=0, msg\_iov=[{iov\_base=&quot;\237\0\0\0\2 **find** \0\7\0\0\0 **brands** \0\3 **filter** \0\5\0\0\0\0\3 **sort**** \ **0\25\0\0\0\20created\_at\0\377\377\377\377\0\3projection\0\5\0\0\0\0\10returnKey\0\0\10** showRecordId**\0\0\3lsid\0\36\0\0\0\5id\0\20\0\0\0\4\220\345o\227e\tOl\205 \2764\3734]\263\0\2$db\0\10\0\0\0**db1**\0\0&quot;, iov\_len=159}], msg\_iovlen=1, msg\_controllen=0, msg\_flags=0}, 0) = 159

- 19317 **1587832480**.850233 write(5, &quot;2020-04-25T18:34:40.850+0200 I **ACCESS** [conn2608091] SASL SCRAM-SHA-1 **authentication failed** for **admin** on **db1** from client **203.0.113.10:6228**** 7 **;** UserNotFound: Could not find user** admin@db1\n&quot;, 196) = 196

The dump above show 2 types of syscalls being intercepted. According to the Linux socket programming official documentation syscalls behave like follow:

- **Sendmsg** : function is conceptually the foundation for all the write functions, as it pertains to sockets { int sendmsg(int s, const struct msghdr \*msg, unsigned int flags);}The function&#39;s arguments are described as follows: (The socket s to send a message on, The message header structure pointer msg, which will control the operation of this function call, The optional flag bits argument flags. These are the same flags that are valid for send(2) or sendto(2) function calls.)
- **Recvmsg** : is a natural counterpart of sendmsg { int recvmsg(int s, struct msghdr \*msg, unsigned int flags); } The function arguments are as follows: (The socket s to receive a message from, The message header structure pointer msg, which will control the operation of this function call, The optional flag bits argument flags, These are the same flags that are valid for recv(2) or recvfrom(2) function calls)
- **Write** : is the simplest socket write function. As the name indicates it writes data to the end user. [9]

    1.
### Audit trail for Oracle

      1.
#### Definition

Auditing is the monitoring and recording of selected user database actions. In standard auditing, you use initialization parameters and the AUDIT and NOAUDIT SQL statements to audit SQL statements, privileges, and schema objects, and network and multi-tier activities [14]. Auditing is used for:

- **Enable accountability for actions** : Including actions taken in a particular schema, table, row, or affecting specific content.
- **Investigate suspicious activity** : For example, when a user tries to alter the content or structure of a table, while an administrator has enabled audit on that specific table, The action will trigger an audit trail input.
- **Notify an auditor of actions by an unauthorized use** : For example, a user tries to delete a table without proper authorization.
- **Detect problems with an authorization or access control implementation** : For example, when an implemented audit is triggered while the security prohibited such actions you know that there are anomalies in the policy.
- **Address auditing requirements for compliance** : Regulations such as the following have common auditing-related requirements:
  - Sarbanes-Oxley Act
  - Health Insurance Portability and Accountability Act (HIPAA)
  - International Convergence of Capital Measurement and Capital Standards: a Revised Framework (Basel II)
  - Japan Privacy Law
  - General Data Protection Regulation (GDPR)
- **Monitor and gather data about specific database activities** : For example, the administrator can access data about the health of the database in terms of peak time requests and resource allocation.

      1.
#### Configuration

In order to configure Audit trail in Oracle express database you need to login using SYS username.

To audit all unsuccessful SELECT, INSERT, and DELETE, EXECUTE PROCEDURE, by all database users, and by individual audited statement, can be activated using this query:

AUDIT SELECT TABLE, INSERT TABLE, DELETE TABLE, EXECUTE PROCEDURE BY ACCESS WHENEVER NOT SUCCESSFUL;

To audit errors in the network protocol or in the network layer you can use this query:

AUDIT NETWORK;

      1.
#### Intercepting data

The Audit trail is saved into XML file in this path: ORACLE\_BASE/admin/ORACLE\_SID/adump

If the Sniffer checks the contents of the folder and does not find any file, this condition triggers the use of sniffer to ask the user of SYS credentials. When the user provides them sniffing agent logs into the oracle database, activates the Audit trail and starts sniffing on the creation of triggers.

Figure: Parsed audit trail ![](RackMultipart20200429-4-1ylqyc8_html_f69d3ec6c9dae673.png)

Figure: Sniffing agent parsing audit destination file

Highlighted in blue are the data parsed from the audit trail XML file.

XML audit trail example:

\&lt;?xml version=&quot;1.0&quot; encoding=&quot;UTF-8&quot; ?\&gt;

\&lt;Audit xmlns=&quot;http://xmlns.oracle.com/oracleas/schema/dbserver\_audittrail-10\_2.xsd&quot; xmlns:

xsi=&quot;http://www.w3.org/2001/XMLSchema-instance&quot; xsi:schemaLocation=&quot;http://xmlns.oracle.com/

oracleas/schema/dbserver\_audittrail-10\_2.xsd&quot;\&gt;

\&lt;Version\&gt;10.2\&lt;/Version\&gt;

\&lt;AuditRecord\&gt;

\&lt;Session\_Id\&gt;108844\&lt;/Session\_Id\&gt;

\&lt;StatementId\&gt;10\&lt;/StatementId\&gt;

\&lt;EntryId\&gt;1\&lt;/EntryId\&gt;

\&lt;Extended\_Timestamp\&gt;2005-10-10T18:26:18.720548\&lt;/Extended\_Timestamp\&gt;

\&lt;DB\_User\&gt;ADMIN\&lt;/DB\_User\&gt;

\&lt;OS\_User\&gt;oracle\&lt;/OS\_User\&gt;

\&lt;Userhost\&gt;randuser1\&lt;/Userhost\&gt;

\&lt;OS\_Process\&gt;11556\&lt;/OS\_Process\&gt;

\&lt;Instance\_Number\&gt;0\&lt;/Instance\_Number\&gt;

\&lt;Object\_Schema\&gt;BANK\&lt;/Object\_Schema\&gt;

\&lt;Object\_Name\&gt;ACCOUNTS\&lt;/Object\_Name\&gt;

\&lt;Action\&gt;103\&lt;/Action\&gt;

\&lt;Returncode\&gt;0\&lt;/Returncode\&gt;

\&lt;Scn\&gt;33344741\&lt;/Scn\&gt;

\&lt;Sql\_Bind\&gt;#1(3):107\&lt;/Sql\_Bind\&gt;

\&lt;Sql\_Text\&gt;select \* from bank.accounts where account\_number = :i\&lt;/Sql\_Text\&gt;

\&lt;/AuditRecord\&gt;

\&lt;/Audit\&gt;

**JSON conversion from XML**

![](RackMultipart20200429-4-1ylqyc8_html_b2e7e662e0726be7.png)

Figure: Sniffer converting XML to JSON

  1.
## Data transfer

Transferring data from client&#39;s server which hosts the sniffer to the Elasticsearch server was done using Python Elasticsearch client.

    1.
### Elasticsearch client

The client used to connect to the Elasticsearch server to push data was designed as a thin wrapper to the REST API to provide maximum flexibility. It uses persistent pool connections (each configured connection works as a sniffing node). Out of the box you are able to choose between two HTTP protocol implementations, basic HTTP or over SSL. HTTP basic connection:

es = Elasticsearch(hosts= &quot;user:password@1.1.1.1:9200&quot;)

Creating an object of the Elasticsearch class and configure it with the appropriate informations such as user, password, ip address of the server.

      1.
#### SSL and authentication

SSL (Secure Sockets Layer) and its successor, TLS (Transport Layer Security), are protocols for establishing authenticated and encrypted links between networked computers. SSL/TLS The most current version is TLS 1.3, defined in RFC 8446 (August 2018).

![](RackMultipart20200429-4-1ylqyc8_html_8d0ae2c62e39fa54.png)

_Figure 21. HTTP compared to HTTP over SSL_

SSL provides secure symmetric key exchange over an asymmetric cryptographic algorithm, in order to eliminate session hijacking and non-encrypted packet interception.

In order to secure transport layer of the Elasticsearch client it is imperative to use an SSL connection as depicted below: es=Elasticsearch(hosts=&quot;user:password@1.1.1.1:443&quot;,use\_ssl=True,verify\_certs=True,ca\_certs=certifi.where())

      1.
#### Data commit to server

Elasticsearch server works on JSON formatting and therefore it is imperative to provide documents formatted as such. The es objected from the module class takes two parameters as shown below:

es.index(index=&quot;some\_index&quot;, id=1, body=some\_query)

- Index: is the name of the index in which you will add data to.
- Id: Manually selecting the identifier of the document (if left empty a randomly generated identifier will be selected)

Body: is the JSON formatted document.

  1.
## Elasticsearch

The choice of data to store was mainly driven by the amount of parameters we could extract from DBMS syscalls.

For MySQL version prior to 5.5 this mapping was used due to the only availability of queries.

| Variable | Description | datatype |
| --- | --- | --- |
| Sniffer\_id | This column contains the account id of the registered user. (for data tracking) | String |
| Executed | This column contains the Timestamp of the executed time of the Query | Timestamp (unix) |
| Query | This column contains the Query executed. | Text |

_Table 4. Intercepted data on MySQL 5.5 and older_

| Variable | Description | Datatype |
| --- | --- | --- |
| Sniffer\_id | This column contains the account id of the registered user. (for data tracking) | String |
| Executed | This column contains the Timestamp of the executed time of the Query | Timestamp(unix) |
| Query | This column contains the Query executed. | Text |
| Data | This column contains the Error generated by MySQL | Text |
| Message | This column contains the Triggered Regex (Success/ Warning/ Error) | Text |

_Table 5. Intercepted data on MySQL newer than 5.5_

| Variable | Description | Datatype |
| --- | --- | --- |
| Sniffer\_id | This column contains the account id of the registered user. (for data tracking) | String |
| STATUS | This column contains the Timestamp of the executed time of the Query. | String |
| CLIENT\_TRML | Identifier of User terminal | String |
| LENGTH | refers to the total number of bytes used in this audit record. | Integer |
| ACTION | is a numeric value representing the action the user performed. | Integer |
| ACTION\_NUMBER | Action code number. | Integer |
| SESSIONID | indicates the audit session ID number. | Integer |
| CLIENT\_ADDR | Client&#39;s machine IP address. | String |
| PRIVILEGE | System privileges granted or revoked by a GRANT or REVOKE statement | String |
| DBID | is a database identifier. | String |
| CLIENT\_USER | Client&#39;s username. | String |
| USERHOST | Client&#39;s host machine name | String |

_Table 6. Intercepted audit trail on Oracle Express_

| Variable | Description | Datatype |
| --- | --- | --- |
| Sniffer\_id | This column contains the account id of the registered user. (for data tracking) | String |
| Time | This column contains the Timestamp of the executed time of the Query | Timestamp(unix) |
| Action | Action on the data if (find, update, drop, etc) | String |
| Database | Database name | String |
| Collection | Collection name | String |
| Data | Triggered REGEX | String |

_Table 7. Intercepted queries on MongoDB_

| Variable | Description | Datatype |
| --- | --- | --- |
| Sniffer\_id | This column contains the account id of the registered user. (for data tracking) | String |
| Time | This column contains the Timestamp of the executed time of the Query | Timestamp(unix) |
| Action | Action on the data if (find, update, drop, etc) | String |
| Database | Database name | String |
| Collection | Collection name | String |
| Data | Triggered REGEX | String |
| ConId | Realtime connected users on the database | String |
| IP | IP address of the user | String |
| Port | Port address of the user | Integer |
| User | Username of the connected application or user | String |

_Table 8. Intercepted alerts on MongoDB_

For each DBMS a specific mapping system was set in place to monitor from available data to maximize result and minimize false positives and errors.

The variables extracted in these schema have been intercepted, parsed and sent to the elasticsearch indexes.

  1.
## Anomaly detection using regular expressions

    1.
### Introduction

Using regular expression to detect SQL injection attacks is to watch out for SQL specific meta-characters such as the single-quote (&#39;) or the double-dash (--). In order to detect these characters and their hex equivalents, the following regular expression may be used[10] /((\%3D)|(=))[^\n]\*((\%27)|(\&#39;)|(\-\-)|(\%3B)|(;))/i

Explanation:

This signature first looks out for the = sign or its hex equivalent **(%3D)**. It then allows for zero or more non-newline characters, and then it checks for the single-quote, the double-dash or the semi-colon.

A typical SQL injection attempt revolves around using a single quote in order to hijack the original query to return true. Most of the examples that discuss this attack use the string **1&#39;or&#39;1&#39;=&#39;1**. However, detection of this attack can be easily evaded by providing a value such as **1&#39;or2\&gt;1--**. Thus the only part that is constant in this is the initial value, preceded by a single quote, and then followed by the word **&#39;or&#39;**. The Boolean logic that comes after this may vary to an extent where a generic pattern is either very complex or does not cover all variations. However such attacks can be easly detected by following the regular expression the section 4.3.2 below

    1.
### Regex for typical SQL Injection attack

/\w\*((\%27)|(\&#39;))((\%6F)|o|(\%4F))((\%72)|r|(\%52))/ix

Explanation:

**\w\*** - zero or more alphanumeric or underscore characters

**(\%27)|\&#39;** - the ubiquitous single-quote or its hex equivalent

**(\%6F)|o|(\%4F))((\%72)|r|(\%52)** - the word &#39;or&#39; with various combinations of its upper and lower case hex equivalents.

The use of the &#39;union&#39; SQL query is also common in SQL Injection attacks against a various databases. Detecting single quote and metacharacters using regular expression produces a huge number of false positives, further modifying the query to specifically check for the single-quote and the keyword &#39;union&#39;. It can be extended to every SQL keyword such as &#39;select&#39;, &#39;insert&#39;, &#39;update&#39;, &#39;delete&#39;, etc.

**/((\%27)|(\&#39;))union/ix**

**(\%27)|(\&#39;)** - the single-quote and its hex equivalent

union - the keyword union

  1.
## Neural network and Feature extraction

    1.
### Definition

Neural networks are a set of algorithms, modeled after the human brain, specifically designed to detect, recognize and classify patterns. They translate data through machine perception, labeling or clustering raw input. The patterns they recognize are neumeric, contained in vectors, processed from multiple media types such as text, photos, sounds or more complex such as videos.

Neural networks help us automate and classify. They work on top of the storage layer for classifying and clustering those data. Such algorithms help to group unlabeled data according to similarities among the example inputs, and they classify data when they have a labeled dataset to train on.

- What outcomes do I want? for example, SQL Injection query or not an SQL injection query.
- Do I have the data to accompany those labels? SQL injection queries have been labeled as such or not.

![](RackMultipart20200429-4-1ylqyc8_html_f962f27b20550a54.png)

_Figure 22. basic schema layers of a neural network_

From the figure above we have a very basic schema of a neural network with 3 components such as:

- Input layer: which takes the input from the user
- Hidden layer: it is called hidden layer because we can not access their content
- Output layer: will contain the final result of the processed data.

    1.
### Feature extraction using sklearn

The important aspects of feature extraction without deep diving into the mathematical part of it is :

- Especially when dealing with a large number of variables there is a need for Dimensionality Reduction (reducing the number of data points in the vector space)
- Feature Selection can significantly improve a learning algorithm&#39;s performance

![](RackMultipart20200429-4-1ylqyc8_html_22bd18195d70055c.png)

_Figure 23. variables sensitivity against the classification process_

Choosing the appropriate amount of dimension to work on is a trial and error process. That mean you need to tweak the amount of features in order to get the best possible result without overfitting or underfitting the model. People have been using genetic algorithms for doing the tweaking in an automatic way. Most likely the number of input is much higher then what we have so doing it manually will take much more time to reach a reasonable result.

![](RackMultipart20200429-4-1ylqyc8_html_b60dc370f54a7894.png)

_Figure 24. Feature extraction process_

Vectorizer = CountVectorizer( min\_df=2, max\_df=0.7, stop\_words=stopwords.words(&#39;english&#39;))

queries\_vec = vectorizer.fit\_transform(df[&#39;Query&#39;]).toarray()

CountVectorizer is a Sklearn function that converts a collection of text documents to a matrix of token counts. This implementation produces a sparse representation of the counts using scipy.sparse.csr\_matrix are going to be stored in Vectorizer.

In our case the df variable is the pandas data frame containing all the queries also known as the X column of the model and the label to the queries also known as Y.

df[&#39;Query&#39;] is the query column that we need to feed to the vectorizer model.

Since the size of the queries are different from each other the amount of features extracted will also be different. This will lead to a major problem when dealing with the prediction after training the model. A mitigation to this problem is to set the maximum number of features to a certain number. The appropriate measure is to apply a median function to the features extracted and use it as max\_feature parameter. (for example max\_features=80)

    1.
### Keras

Keras is a TensorFlow&#39;s high-level API for building and training deep learning models. It&#39;s used for fast prototyping, state-of-the-art research, and production. Keras contains numerous implementations of commonly used neural-network building blocks such as layers, objectives, activation functions, optimizers, and a host of tools to make working with image and text data easier to simplify the coding necessary for writing deep neural network code [11].

    1.
### Dataset preparation

Selecting a sample of 10,000 queries that have been labeled from datasets found on github.

![](RackMultipart20200429-4-1ylqyc8_html_802a4b9530dd17d1.png)

_Figure 25. Before vectorization_

![](RackMultipart20200429-4-1ylqyc8_html_f9dcf95a5191268a.png)

_Figure 26. Dataset after applying the vectorization function_

    1.
### Model accuracy

Splitting the dataset into 8,000 queries for training and 2,000 for validation. And using 10 epochs. One forward pass and one backward pass of all the training examples. In our model we are using the same batch size for 10 consecutive iterations.

![](RackMultipart20200429-4-1ylqyc8_html_b185ca36f9e6052a.png)

_Figure 27. Model training_

![](RackMultipart20200429-4-1ylqyc8_html_c9c80db51788d0f8.png)

_Figure 28. The final accuracy reached at the end of the 10 epochs is 98.45%._

  1.
## Comparing Regular expression and Neural network techniques

    1.
### Empirical comparison

In the case of SQL injections the fact of covering patterns that are suspicious by creating regular expression is not a versatile task. Since the attacker can easily bypass those filters using multiple methods that are effective to such mechanisms. For example:

- Replacing white spaces with &quot;\*\*&quot; like follow (0/\*\*/or/\*\*/1) is equal to (0 or 1)
- Stripped input by replacing select with (seLect, %00select, %53%45%4c%45%43%54)
- Using HEX by replacing the input with (0x616c6661726f732--) which translates to &quot;alfaros&quot;

Attackers are using more and more sophisticated methods to avoid detection and raising flags when targeting infrastructures. For that matter they are using automated tools for speeding the process of exploiting DBMS vulnerabilities while trying to bypass the most common filters.

Since the Neural network learns from the dataset provided and creates a model to predict any kind of attack common or sophisticated. No matter the kind of escape or bypass the attacker is trying to perform there is always much higher chance of detecting such actions.

| Method | Regular Expression | Neural Network |
| --- | --- | --- |
| Accuracy | ~80% | 98.45% |
| Processing time (100 query on 2 vCore, 4GB memory VPS) | ~18 second | 1-2 seconds |
|


 Memory usage | The more expression you use the more memory is going to be used to cache all the filters for a faster process. Because it is not build to handle such large amount of data. **Very heavy on memory** | The use of a neural network made the upgrade to a 4GB or memory server very necessary, Since Tensorflow uses at least 1GB of RAM. **Very Heavy on memory** |
|

 Real life applications | If your application uses a very limited number of queries and security is not a concern to your business continuity because of restricted access (private network) | If your application is accessible from the internet and open to everyone it is preferable to apply a Neural network algorithm to monitor your daily activities. |

_Table 9. Comparing Regular expression and Neural network_

  1.
## Dashboard development phase

    1.
### Integrated development environment (IDE)

      1.
#### Definition

An integrated development environment (IDE) is a software application that provides comprehensive facilities to computer programmers for software development. An IDE normally consists of at least a source code editor, build automation tools and a debugger [12].

      1.
#### Cloud9

![](RackMultipart20200429-4-1ylqyc8_html_3b9d3e503b064a79.png)

_Figure 29. Cloud9 logo_

Cloud9 is an integrated development environment that runs directly the dev or prod server. This highly configurable software is build with nodejs and works as a website.

You would need a browser to access the IDE and don&#39;t need to install anything on your machine. Your code is accessible from anywhere when you have the appropriate credentials.

    1.
### Sign-in and sign-up

The plateforme is open to public beta. You would need to create an account and request the service from the administrator to download the Sniffing agent.

![](RackMultipart20200429-4-1ylqyc8_html_5f7a33333abf9baa.png)

_Figure 30. sign-up page_

![](RackMultipart20200429-4-1ylqyc8_html_c033b191f10c5069.png)

_Figure 31. Download page for the sniffing agent_

Once you have successfully installed and configured the sniffer, you will start receiving insights in real time as shown in the Figure below.

![](RackMultipart20200429-4-1ylqyc8_html_ef53f6f42f5826ad.png)

_Figure 32. Home page (insights)_

The dashboard contains all the executed queries since you started the sniffer.

- The request by day graph is self explanatory as it show how many queries are being run on your DBMS.
- Traffic Analysis is a graph that show the number of suspected queries and normal ones
- Latest Queries show the latest 300 queries. (Queries that are in red are highly suspicious, in white are normal)
- Queries percentage section contains the type of queries (Select, Insert, Update, Delete, Grant, Drop)

Multiple DBMS are being supported simultaneously on the dashboard and you can switch between them. The supported ones are Mysql, Oracle express, MongoDB.

![](RackMultipart20200429-4-1ylqyc8_html_66fd86f7ec4245f4.png)

_Figure 33. DBMS list selection._

  1.
## User agreement and Security implications

The content of this dashboard is and should be closely regulated. The end user has to acknowledge that his data is being stored in an external server then his. A user agreement document is not yet available for users to comply with.

    1.
### Security risks

Intercepting internal database queries is a severe security risk for companies and businesses relying on such services to be private. An attacker can use such methods by gaining access to private servers and run the sniffing agent to intercept sensitive user informations (such as user or banking credentials)

## References

[1]: [https://www.gasystems.com.au/database-security-important/](https://www.gasystems.com.au/database-security-important/)

[2]: [https://www.oxfordlearnersdictionaries.com/definition/english/methodology](https://www.oxfordlearnersdictionaries.com/definition/english/methodology)

[3]: [https://www.agilealliance.org/agile101/](https://www.agilealliance.org/agile101/)

[4]: [https://www.guru99.com/what-is-dbms.html](https://www.guru99.com/what-is-dbms.html)

[5]: [https://strace.io/](https://strace.io/)

[6]: [https://www.techopedia.com/definition/30937/database-activity-monitoring-dam](https://www.techopedia.com/definition/30937/database-activity-monitoring-dam)

[7]: [https://marutitech.com/elasticsearch-can-helpful-business/](https://marutitech.com/elasticsearch-can-helpful-business/)

[8]:[https://opensource.com/article/19/10/strace](https://opensource.com/article/19/10/strace)

[9]: [http://alas.matf.bg.ac.rs/manuals/lspe/snode=152.html](http://alas.matf.bg.ac.rs/manuals/lspe/snode=152.html)

[10]: [https://books.google.tn/books?id=V7eqCAAAQBAJ&amp;pg=PA337](https://books.google.tn/books?id=V7eqCAAAQBAJ&amp;pg=PA337&amp;lpg=PA337#v=onepage&amp;q&amp;f=false)

[11]: [https://www.tensorflow.org/guide/keras](https://www.tensorflow.org/guide/keras)

[12]: [https://en.wikipedia.org/wiki/Integrated\_development\_environment](https://en.wikipedia.org/wiki/Integrated_development_environment)

[13]: [https://dzone.com/articles/what-is-elasticsearch-and-how-it-can-be-useful](https://dzone.com/articles/what-is-elasticsearch-and-how-it-can-be-useful)

## Figures

[1]: [http://alfaros.tn/](http://alfaros.tn/)

[3]: [https://www.redhat.com/en/blog/red-hat-continues-lead-linux-server-market](https://www.redhat.com/en/blog/red-hat-continues-lead-linux-server-market)

[4]: [https://www.eversql.com/most-popular-databases-in-2017-according-to-stackoverflow-survey/](https://www.eversql.com/most-popular-databases-in-2017-according-to-stackoverflow-survey/)

[5]:[https://www.mytechlogy.com/IT-blogs/14819/understanding-the-scope-of-database-activity-monitoring](https://www.mytechlogy.com/IT-blogs/14819/understanding-the-scope-of-database-activity-monitoring/#.XqTBnWRKhTY)

[6]: [https://www.esecurityplanet.com/products/top-database-security-tools.html](https://www.esecurityplanet.com/products/top-database-security-tools.html)

[7]: [https://www.technology-explained.com/elasticsearch-explained/](https://www.technology-explained.com/elasticsearch-explained/)

[8]: [https://dzone.com/articles/what-is-elasticsearch-and-how-it-can-be-useful](https://dzone.com/articles/what-is-elasticsearch-and-how-it-can-be-useful)