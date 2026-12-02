#!/usr/bin/env python2.7
import re
from pygtail import Pygtail
import os
from string import digits
import subprocess
from elasticsearch import Elasticsearch
import subprocess
import glob
import json
import threading
import requests
import time
from linux_metrics import cpu_stat

pattern = [
 "SELECT\s((\*)|(DISTINCT\s[a-zA-Z,]+)|([\sa-zA-Z,()]+))\sFROM\s([A-Z][a-z]+|[a-z]+)((\sORDER\sBY\s([A-Z][a-z]+|[a-z]+)))?\;$",
"SELECT\s((\*)|(DISTINCT\s[a-zA-Z,]+)|([\sa-zA-Z,]+))\sFROM\s([A-Z][a-z]+|[a-z]+)((\sORDER\sBY\s([A-Z][a-z]+|[a-z]+)))?\;$",
"SELECT\s((\*)|(DISTINCT\s[a-zA-Z,]+)|([\sa-zA-Z,]+))\sFROM\s([A-Z][a-z]+|[a-z]+)((\sORDER\sBY\s([A-Z][a-z]+|[a-z]+)))?((\sWHERE\s[\sa-zA-Z,\*\'\=]+))?((\;))?$",
"SELECT\sCOUNT\s\*\sFROM\s([A-Z][a-z]+|[a-z]+)\;$",
"SELECT\s((\*)|([\sa-zA-Z,]+))\sFROM\s([A-Z][a-z]+|[a-z]+)((\sWHERE\s[\sa-zA-Z,\*\'\=]+))((\;))?$",
"SELECT\s([a-zA-Z]+)\(([a-zA-Z]+)\)\sFROM\s([A-Z][a-z]+|[a-z]+)\;$",
"SELECT\s((\*)|([\sa-zA-Z,()]+))\sFROM\s([A-Z][a-z]+|[a-z]+)\sWHERE\s.+?\;$",
"INSERT INTO\s([a-zA-Z\(\)\,\s]+)\sVALUES([a-zA-Z\(\)\,\s\'\d]+)\;$",
"DELETE((\s)|(\s[a-zA-Z]+\s))FROM\s([A-Z][a-z]+|[a-z]+)\sWHERE\s.+?\;$",
"[\x22\x27]\s*OR\s*\d+\x3d\d+", "(OR|AND)(\s+?).+?=[\x22\x27](\s+?)[\x22\x27]$",
"(OR|AND)(\s+?).+?=(\s+?)[\x22\x27]$", "([\x22\x27])?(\s+?)--(\s+?)([\x22\x27])?",
".+?=[\x22\x27]\*[\x22\x27]\s(AND|OR)\s.+?=[\x22\x27][\x22\x27]", "\x3bDROP","--",
"((\x27)|(\x22))\*((\x27)|(\x22))",
"\w*((\%6F)|(\%4F))((\%72)|(\%52))(\s?)((\%27)|(\'))",".+?(\%2A).+?$"]
es = Elasticsearch(hosts=os.environ.get("ELASTICSEARCH_URL", "http://localhost:9200"))
"""
es_mapping = {
    "settings" : {
    "number_of_replicas": 1
    },
    'mappings': {
            'properties': {
               'Sniffer_id': {'type': 'text'},
               'STATUS':  {'type': 'boolean'},
               'CLIENT_TERMINAL': {'type': 'text'},
               'PRIVILEGE': {'type': 'text'},
               'CLIENT_USER': {'type': 'text'},
               'USERHOST': {'type': 'text'},
               'DBID': {'type': 'long'},
               'ACTION_NUMBER': {'type': 'short'},
               'SESSIONID': {'type': 'long'},
               'LENGTH': {'type': 'short'},
               'TIME': {'type': 'date'},
               'ACTION': {'type': 'text'},
               'CLIENT_ADDRESS': {'type': 'ip'}
            }
    }
}
es.indices.create(index = 'oracle_audit', body = es_mapping)

es_mapping = {
    "settings" : {
    "number_of_replicas": 1
    },
    'mappings': {
            'properties': {
                'Sniffer_id': {'type': 'text'},
                'executed': {'type': 'date'},
                'Query': {'type': 'text'}
            }
    }
}
es.indices.create(index = 'mysql_query', body = es_mapping)
es_mapping = {
    "settings" : {
    "number_of_replicas": 1
    },
    'mappings': {
            'properties': {
                'Sniffer_id': {'type': 'text'},
                'Message': {'type': 'text'},
                'Query': {'type': 'text'},
                'executed': {'type': 'date'},
                'Data': {'type': 'text'}
            }
    }
}
es.indices.create(index = 'mysql_alert', body = es_mapping)


es_mapping = {
    "settings" : {
    "number_of_replicas": 1
    },
    'mappings': {
            'properties': {
                'Sniffer_id': {'type': 'text'},
                'Time': {'type': 'date'},
                'Action': {'type': 'text'},
                'Database': {'type': 'text'},
                'Collection': {'type': 'text'},
                'Data': {'type': 'text'}
            }
    }
}
es.indices.create(index = 'mongo_query', body = es_mapping)

es_mapping = {
    "settings" : {
    "number_of_replicas": 1
    },
    'mappings': {
            'properties': {
                'Sniffer_id': {'type': 'text'},
                'Time': {'type': 'date'},
                'Action': {'type': 'text'},
                'Database': {'type': 'text'},
                'Collection': {'type': 'text'},
                'Data': {'type': 'text'},
                'ConId': {'type': 'text'},
                'IP': {'type': 'text'},
                'Port': {'type': 'text'}
                'User': {'type': 'Nested'}

            }
    }
}
es.indices.create(index = 'mongo_alerts', body = es_mapping)
"""
#sqlplus audit path
def run_sqlplus(sqlplus_script):

    """
    Run a sql command or group of commands against
    a database using sqlplus.
    """

    p = subprocess.Popen(['sqlplus','/nolog'],stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    (stdout,stderr) = p.communicate(sqlplus_script.encode('utf-8'))
    stdout_lines = stdout.decode('utf-8').split("\n")
    return stdout_lines


def getpath(login):
    sqlplus_script="""
    connect """+login+"""
    show parameter audit;
    exit
    """
    sqlplus_output = run_sqlplus(sqlplus_script)

    for line in sqlplus_output:
        if "audit_file_dest" in line:
            return (line.split(" ")[7])

#sqlplus audit path



def detect_dbms():
    sgbd = []
    supported_sgbds= [ "mysqld","mariadb", "oracle", "sqlite", "mongod"]
    for support in supported_sgbds:
        if support== "oracle":
            oracle= subprocess.Popen("ps  -eo user | grep oracle",shell=True,stdout=subprocess.PIPE,)
            stdout_list = oracle.communicate()[0].split('\n')
            if len(stdout_list)>1:
                sgbd.append(support)
        else:
            running=subprocess.Popen(['pgrep', '-c', support], stdout=subprocess.PIPE).communicate()[0]
            if int(running)>0:
                sgbd.append(support)
    return sgbd

def oracle_menu():
    return input("""
    1: Oracle Database audit path (manually)
    2: Oracle login Credentials
Please enter your choice: """)

def detect_logfile():
    choice_oracle=oracle_menu()
    if choice_oracle == 1:
        logdir=raw_input("Audit directory for Oracle:")
        list_of_files = glob.glob(logdir+'/*') # * means all if need specific format then *.csv
        latest_file = max(list_of_files, key=os.path.getctime)
        if(latest_file[-1]=="d" and latest_file[-2]=="u" and latest_file[-3]=="a"  ):
            return latest_file
        else:
            print("No audit file found, Please verify your audit_file_dest and try again")
            oracle_menu()
    elif choice_oracle == 2:
        creds = raw_input("Please enter login/password:")
        list_of_files = glob.glob(getpath(creds)+'/*') # * means all if need specific format then *.csv
        latest_file = max(list_of_files, key=os.path.getctime)
        return latest_file
    else:
        print("You must only select either 1,2")
        print("Please try again")
        oracle_menu()

def menu():
    print("************MAIN MENU**************")
    #time.sleep(1)
    choice= 1
    #choice = input("""
    #1: Sniffing Agent and Log Access (RECOMMANDED)
    #2: Sniffing Agent only
    #3: Log File only
#Please enter your choice: """)
    logfile=[]
    #pl = subprocess.Popen(['ps', '-U', '0'], stdout=subprocess.PIPE).communicate()[0]
    sgbd= detect_dbms()
    if len(sgbd)==0:
        print("No database software is currently running on you OS")
        return None, None,None
    else:
        print("Database software currently running on you OS are: "+str(sgbd))
        if (choice == 1 or choice == 2 or choice == 3 ):
            if(choice==1 or choice==3):
                for Db in sgbd:
                    #logfile.append(input("Log file path for "+ Db +": "))
                    if Db=="oracle" :
                        logfile=detect_logfile()
            else:
                print("Sniffing started ... ")
        else:
            print("You must only select either 1,2,3")
            print("Please try again")
    return choice,sgbd,logfile


class ThreadingOracle(object):
    """ Threading example class
    The run() method will be started and it will run in the background
    until the application exits.
    """

    def __init__(self, interval=1):
        """ Constructor
        :type interval: int
        :param interval: Check interval, in seconds
        """
        self.interval = interval

        thread = threading.Thread(target=self.run, args=())
        thread.daemon = True                            # Daemonize thread
        thread.start()                                  # Start the execution

    def run(self):
        """ Method that runs forever """
        i=0
        j=0
        intro=0

        jsonlog={}
        while(True):
            for line in Pygtail(logfile):
                if j == 0:
                    intro=intro+1
                    if intro ==14:
                        j=1
                else:
                    jsonlog= {}
                    if ord(line[0])==10 and len(line)==1:
                        i=0
                    else:
                        i=i+1
                        if i==1:
                            TIME = line.rstrip().replace("'","")
                        elif  "LENGTH" in line :
                            LENGTH = line.split(":")[1].rstrip()[1:]
                        elif  "ACTION :" in line:
                            ACTION=line.split("]")[1].rstrip()[1:]
                        elif  "DATABASE USER" not in line and "  2  " in line :
                            ACTION=ACTION+line.rstrip()
                        elif  "DATABASE USER" not in line and "  3  " in line :
                            ACTION=ACTION+line.rstrip()
                        elif  "DATABASE USER" not in line and "  4  " in line :
                            ACTION=ACTION+line.rstrip()
                        elif  "DATABASE USER" not in line and "  5  " in line :
                            ACTION=ACTION+line.rstrip()
                        elif  "DATABASE USER" in line:
                            DATABASE_USER=line.split("]")[1].rstrip()[1:]
                        elif  "PRIVILEGE" in line:
                            PRIVILEGE=line.split("]")[1].rstrip()[1:]
                        elif  "CLIENT USER" in line:
                            CLIENT_USER=line.split("]")[1].rstrip()[1:]
                        elif  "CLIENT TERMINA" in line:
                            CLIENT_TERMINAL=line.split("]")[1].rstrip()[1:]
                        elif  "STATUS" in line:
                            if line.split("]")[1].rstrip()[1:].replace("'", "")=="0":
                                STATUS=False
                            else:
                                STATUS=True
                        elif  "DBID" in line:
                            DBID=line.split("]")[1].rstrip()[1:]
                        elif  "SESSIONID" in line:
                            SESSIONID=line.split("]")[1].rstrip()[1:]
                        elif  "USERHOST" in line:
                            USERHOST=line.split("]")[1].rstrip()[1:]
                        elif  "CLIENT ADDRESS" in line:
                            CLIENT_ADDRESS=line.split("]")[1].rstrip()[1:].replace("'","")
                            if CLIENT_ADDRESS=="":
                                CLIENT_ADDRESS="255.255.255.255"
                        elif  "ACTION NUMBER" in line:
                            ACTION_NUMBER = line.split("]")[1].rstrip()[1:]
                            jsonlog={"Sniffer_id": username,"TIME": TIME.replace(TIME[:4], '')[:-7], "LENGTH": LENGTH.replace("'","") , "ACTION": ACTION.replace("'","") , "PRIVILEGE": PRIVILEGE.replace("'","") , "CLIENT_USER":CLIENT_USER .replace("'",""), "CLIENT_TERMINAL":CLIENT_TERMINAL.replace("'",""), "STATUS":STATUS, "DBID": DBID.replace("'",""), "SESSIONID":SESSIONID.replace("'",""), "USERHOST":USERHOST.replace("'","") , "CLIENT_ADDRESS": CLIENT_ADDRESS, "ACTION_NUMBER": ACTION_NUMBER.replace("'","")}
                            print(jsonlog)
                            res = es.index(index="oracledb", body=jsonlog)
                            if res['result']=='created':
                                print(res)
class ThreadingMysql(object):
    """ Threading example class
    The run() method will be started and it will run in the background
    until the application exits.
    """

    def __init__(self, interval=1):
        """ Constructor
        :type interval: int
        :param interval: Check interval, in seconds
        """
        self.interval = interval
        thread = threading.Thread(target=self.run, args=())
        thread.daemon = True                            # Daemonize thread
        thread.start()                                  # Start the execution
    def run(self):
        """ Method that runs forever """
        stracefile = 'testMysql'
        access  = ['Access denied', 'CREATE', 'Warning', 'Unknown column', 'You have an error', "doesn't exist", "already exists" ,"No database selected" , "MSG_DONTWAIT"]
        os.system('strace -e sendto,write -f -ttt -q -T  -o '+stracefile+' -p $(pgrep -x mysqld) -s 3350&')
        time.sleep(2)
        os.system("echo '' > "+stracefile)
        logfile = open(stracefile,"r")
        loglines = follow(logfile)
        combined = "(" + ")|(".join(pattern) + ")"
        while(True):
            for line in loglines:
                String=line.replace("\\" , "")
                if "write" and "Queryt" in String:
                    tt= String.replace("  ", "")
                    data= tt[tt.find('Queryt')+len('Queryt'):tt.rfind('n",')]
                    executed= String.split(" ")[1]
                    injection = re.search(combined, data)
                    attack = 'Injection' if injection else 'Normal'
                    syscall={"Sniffer_id": username, "executed": executed ,"Query": data, "type": attack}
                    res = es.index(index="mysql_query", body=syscall)
                    if res['result']=='created':
                        print(res)
                elif "sendto" in String:
                    g= re.split(r',',String)
                    if len(g)> 1:
                        for a in access:
                            if re.search(a, g[1], re.IGNORECASE):
                                executed= String.split(" ")[1]
                                syscall={"Sniffer_id": username , "data": g[1].translate(None, digits)[4:], "executed": executed , "Message": a}
                                res = es.index(index="mysql_alert", body=syscall)
                                if res['result']=='created':
                                    print(res)
            #os.system("echo '' > "+stracefile)

def follow(thefile):
        thefile.seek(0,2)
        while True:
            line = thefile.readline()
            if not line:
                time.sleep(1)
                continue
            yield line
def is_json(myjson):
  try:
    json_object = json.loads(myjson)
  except ValueError as e:
    return False
  return True
class ThreadingMongo(object):
    """ Threading example class
    The run() method will be started and it will run in the background
    until the application exits.
    """
    def __init__(self, interval=1):
        """ Constructor
        :type interval: int
        :param interval: Check interval, in seconds
        """
        self.interval = interval
        thread = threading.Thread(target=self.run, args=())
        thread.daemon = True                            # Daemonize thread
        thread.start()                                  # Start the execution
    def run(self):
        stracefile = 'testMongo'
        access  = [ 'insert' ,'remove' ,'find']
        os.system('strace -e recvmsg,sendmsg,write -q -ttt -f -o '+stracefile+' -p $(pgrep mongod) -s 1000 &')
        time.sleep(2)
        os.system("echo '' > "+stracefile)
        logfile = open(stracefile,"r")
        loglines = follow(logfile)
        while(True):
            for line in loglines:
                #for inside queries
                if( "recvmsg" in line  and "msg_iov=" in line):
                    data2= line.split("msg_iov=")[1]
                    data =data2.split(", msg_iovlen=")[0].translate(None, digits).replace("\\", " ").replace("  ", " ").replace("  ", " ").replace("  ", " ").replace("  ", " ")
                    for a in access:
                        if re.search(a, data, re.IGNORECASE):
                            timestamp=line.split(" ")[1]
                            data1=data.split(" ")
                            if timestamp=='':
                                timestamp=line.split(" ")[2]
                                if timestamp=='':
                                    timestamp=line.split(" ")[3]
                            if len(data1[1])<2:
                                action= data1[2]
                                collection= data1[2]
                            elif len(data1[2])<2:
                                action= data1[1]
                                collection= data1[3]
                            else:
                                action= data1[1]
                                collection= data1[2]
                            if re.search('remove', data, re.IGNORECASE) and action=='findAndModify':
                                action='remove'
                            database= data1[-3]
                            if len(database)<3:
                                database=''
                            jsondta={ "Sniffer_id": username,"Time": timestamp, "Action": action , "Collection": collection ,"Database": database, "Data": ''}
                            if  jsondta['Collection'] != 'core_store':
                                print(jsondta)
                                #syscall={"epoch": timestamp[1] , "error": a}
                                res = es.index(index="mongo_query", body=jsondta)
                                if res['result']=='created':
                                    print(res)
                                #print String
                elif( "write" in line and "unfinished" not in line and "end connection" not in line and "connection accepted" not in line and "msg_iov=" not in line):
                    timestamp=line.split(" ")[1]
                    if timestamp=='':
                                timestamp=line.split(" ")[2]
                                if timestamp=='':
                                    timestamp=line.split(" ")[3]
                    data =line.replace("\\", " ").replace("  ", " ").replace("  ", " ").replace("  ", " ").replace("  ", " ")
                    #type ACCESS successful and unseccsessful
                    if 'Successfully authenticated' in data:
                        user= data.split(" ")[11]
                        if is_json(user):
                            user=json.loads(user)
                        else:
                            user={}
                        action= data.split(" ")[7]+" "+data.split(" ")[8]
                        database= data.split(" ")[13]
                        ip=data.split(" ")[16].split(":")[0]
                        port= data.split(" ")[16].split(":")[1]
                        conid=data.split(" ")[6].strip("[]")
                        url=  'https://iplocation.com/'
                        r = requests.post(url, data={'ip':ip} , headers={'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/84.0.4110.0 Safari/537.36'})
                        json_country= r.json()['country_code']
                        jsondta={ "country_code":json_country, "Sniffer_id": username,"Time": timestamp, "Action": action , "Collection": '' ,"Database": database, "IP": ip,"Port": port, "Conid" : conid, "Data": '', "User": user}
                        res = es.index(index="mongo_alerts", body=jsondta)
                        
                        if res['result']=='created':
                            print(res)
                    elif 'authentication failed' in data :
                        user= data.split(" ")[12]
                        if is_json(user):
                            user=json.loads(user)
                        action= data.split(" ")[9]+" "+data.split(" ")[10]
                        database= data.split(" ")[14]
                        ip=data.split(" ")[17].split(":")[0]
                        port= data.split(" ")[17].split(":")[1]
                        conid=data.split(" ")[6].strip("[]")
                        url=  'https://iplocation.com/'
                        r = requests.post(url, data={'ip':ip} , headers={'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/84.0.4110.0 Safari/537.36'})
                        json_country= r.json()['country_code']
                        jsondta={"country_code":json_country, "Sniffer_id": username,"Time": timestamp, "Action": action , "Collection": '' ,"Database": database, "IP": ip,"Port": port, "Conid" : conid, "Data": '', "User": user}
                        res = es.index(index="mongo_alerts", body=jsondta)
                        if res['result']=='created':
                            print(res)
                    elif 'received client metadata' in data :
                        user= "{"+data[data.find('{')+len("{"):data.rfind("} n")].rstrip().replace("'", "").replace(', LE (unified) ','')+"}"
                        user = user.replace(', ',', "').replace(': ','": ').replace('{ ','{  "')
                        if is_json(user):
                            user=json.loads(user)
                        else:
                            user= {}
                        action= data.split(" ")[7]+" "+data.split(" ")[8]+" "+data.split(" ")[9]
                        database= data.split(" ")[14]
                        ip=data.split(" ")[11].split(":")[0]
                        port= data.split(" ")[11].split(":")[1]
                        conid=data.split(" ")[6].strip("[]")
                        url=  'https://iplocation.com/'
                        r = requests.post(url, data={'ip':ip} , headers={'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/84.0.4110.0 Safari/537.36'})
                        json_country= r.json()['country_code']
                        jsondta={ "country_code":json_country, "Sniffer_id": username,"Time": timestamp, "Action": action , "Collection": '' ,"Database": database, "IP": ip,"Port": port, "Conid" : conid, "Data": '', "User": user}
                        print(jsondta)
                        print(user)
                        res = es.index(index="mongo_alerts", body=jsondta)
                        if res['result']=='created':
                            print(res)
                    elif 'Unauthorized: not authorized' in data :
                        action= data.split(" ")[7]+" "+data.split(" ")[8]+" "+data.split(" ")[9]
                        conid=data.split(" ")[6].strip("[]")
                        url=  'https://iplocation.com/'
                        r = requests.post(url, data={'ip':ip} , headers={'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/84.0.4110.0 Safari/537.36'})
                        json_country= r.json()['country_code']
                        jsondta={ "country_code":json_country, "Sniffer_id": username,"Time": timestamp, "Action": action , "Collection": '' ,"Database": database, "IP": ip,"Port": port, "Conid" : conid, "Data": '', "User": user}
                        print(jsondta)
                        res = es.index(index="mongo_alerts", body=jsondta)
                        if res['result']=='created':
                            print(res)
                    #print data.split(" ")[11]+" "+data.split(" ")[12]+" "+timestamp
                os.system("echo '' > "+stracefile)


if os.environ['SNIFF_USER'] is None:
    print("env var of SNIFF_USER ")
else:
    username= os.environ['SNIFF_USER']
#username = raw_input("""Please enter your Username: """)
def check_user(username): 
    URL = "https://mmd.khechine.tn/api/v1/sniffer/login"
    PARAMS = {'username':username}
    headers = {'content-type': 'application/json'}
    r = requests.post(url = URL,verify=False, json=PARAMS, headers=headers)
    data = r.json()
    if data['Status']=='ok':
        return True
    else:
        return False


if(check_user(username) ):
    choice, sgbd, logfile= menu()
    if(sgbd!=None):
        for db in sgbd:
            if db=='oracle':
                ThreadingOracle()
                pass
            if db=='mysqld':
                ThreadingMysql()
                pass
            if db=='mongod':
                ThreadingMongo()
                pass

    while(True):
        pass
else:
    username = raw_input("""Please enter your Username: """)

